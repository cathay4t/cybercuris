// SPDX-License-Identifier: Apache-2.0
use std::{
    cell::RefCell,
    io::{self, Write},
    os::fd::RawFd,
    rc::Rc,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use anyhow::Context as _;
use clap::{Arg, ArgAction, Command};
use slint::ComponentHandle;

use crate::{
    keystore::Keystore,
    memory_guard::{MemoryGuard, PasswordBuf, clear_memory},
    totp::{TotpAlgorithm, TotpParams},
};

/// Zero a String's heap-allocated buffer before it is dropped, preventing
/// plaintext secrets from lingering in freed heap memory.
fn zero_string(s: &mut str) {
    unsafe { clear_memory(s.as_bytes_mut()) };
}

/// Write end of the self-pipe. The SIGUSR1 handler writes a byte here.
static mut SIGUSR1_PIPE_WRITE: RawFd = -1;
/// Read end of the self-pipe. Used by the watcher thread.
static mut SIGUSR1_PIPE_READ: RawFd = -1;
/// Atomic flag for CLI subcommands (no event loop to watch the pipe).
static SIGUSR1_RECEIVED: AtomicBool = AtomicBool::new(false);
static FORCE_TTY: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_sigusr1(_sig: libc::c_int) {
    SIGUSR1_RECEIVED.store(true, Ordering::SeqCst);
    let byte: [u8; 1] = [1];
    unsafe {
        if SIGUSR1_PIPE_WRITE >= 0 {
            libc::write(
                SIGUSR1_PIPE_WRITE,
                byte.as_ptr() as *const libc::c_void,
                1,
            );
        }
    }
}

fn setup_signal_handler(pipe_write: RawFd) {
    unsafe {
        SIGUSR1_PIPE_WRITE = pipe_write;
        libc::signal(
            libc::SIGUSR1,
            handle_sigusr1 as *const () as libc::sighandler_t,
        );
    }
}

fn check_and_reset_signal() -> bool {
    SIGUSR1_RECEIVED.swap(false, Ordering::SeqCst)
}

struct CachedKey {
    key: Option<MemoryGuard>,
    loaded_at: Option<Instant>,
    timeout: Duration,
}

impl CachedKey {
    fn new(timeout: Duration) -> Self {
        CachedKey {
            key: None,
            loaded_at: None,
            timeout,
        }
    }

    fn is_valid(&self) -> bool {
        self.key.is_some()
            && self.loaded_at.is_some_and(|t| t.elapsed() < self.timeout)
    }

    /// Returns true if a key was loaded but has now expired.
    fn is_expired(&self) -> bool {
        self.key.is_some()
            && self.loaded_at.is_some_and(|t| t.elapsed() >= self.timeout)
    }

    fn set_timeout(&mut self, timeout: Duration) {
        self.timeout = timeout;
    }

    fn drop_key(&mut self) {
        self.key = None;
        self.loaded_at = None;
    }

    fn set(&mut self, guard: MemoryGuard) {
        self.key = Some(guard);
        self.loaded_at = Some(Instant::now());
    }

    fn as_slice(&self) -> Option<&[u8]> {
        if self.is_valid() {
            self.key.as_ref().map(|k| k.as_slice())
        } else {
            None
        }
    }
}

fn has_wayland() -> bool {
    !FORCE_TTY.load(Ordering::Relaxed)
        && std::env::var_os("WAYLAND_DISPLAY").is_some()
}

fn read_password_tty(prompt: &str) -> anyhow::Result<PasswordBuf> {
    use std::os::fd::AsRawFd;

    let stdin_fd = io::stdin().as_raw_fd();
    let is_tty = unsafe { libc::isatty(stdin_fd) != 0 };

    // Save current terminal settings and disable echo (only if a TTY).
    let saved_term = if is_tty {
        let saved = unsafe {
            let mut term: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(stdin_fd, &mut term) != 0 {
                return Err(anyhow::anyhow!(
                    "tcgetattr failed: {}",
                    io::Error::last_os_error()
                ));
            }
            let saved = term;
            term.c_lflag &= !libc::ECHO;
            if libc::tcsetattr(stdin_fd, libc::TCSANOW, &term) != 0 {
                return Err(anyhow::anyhow!(
                    "tcsetattr failed: {}",
                    io::Error::last_os_error()
                ));
            }
            saved
        };
        Some(saved)
    } else {
        None
    };

    let result = (|| -> anyhow::Result<PasswordBuf> {
        if is_tty {
            eprint!("{prompt}: ");
            io::stderr().flush().ok();
        }
        let mut pass = String::new();
        io::stdin()
            .read_line(&mut pass)
            .context("reading password from stdin")?;
        if is_tty {
            eprintln!();
        }
        let mut pass = pass.trim_end_matches(&['\n', '\r'][..]).to_owned();
        let buf = PasswordBuf::new(&pass)?;
        zero_string(&mut pass);
        Ok(buf)
    })();

    // Restore terminal settings.
    if let Some(saved_term) = saved_term {
        let restore_result =
            unsafe { libc::tcsetattr(stdin_fd, libc::TCSANOW, &saved_term) };
        if restore_result != 0 {
            eprintln!(
                "Warning: failed to restore terminal settings: {}",
                io::Error::last_os_error()
            );
        }
    }

    result
}

fn prompt_unlock_password() -> anyhow::Result<PasswordBuf> {
    if has_wayland() {
        prompt_unlock_password_gui()
    } else {
        read_password_tty("Enter main key password")
    }
}

fn prompt_unlock_password_gui() -> anyhow::Result<PasswordBuf> {
    let dialog = ui::UnlockDialog::new()?;
    slint::set_xdg_app_id(slint::SharedString::from("cybercuris"))?;
    let (tx, rx) = std::sync::mpsc::channel();
    let pending_timers: std::rc::Rc<
        std::cell::RefCell<Vec<Box<slint::Timer>>>,
    > = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));

    let dlg_weak = dialog.as_weak();
    let do_confirm = {
        let dlg_weak = dlg_weak.clone();
        let tx = tx.clone();
        let timers = pending_timers.clone();
        move || {
            let password = if let Some(dlg) = dlg_weak.upgrade() {
                let p = dlg.get_password_text().to_string();
                dlg.hide().ok();
                p
            } else {
                String::new()
            };
            let _ = tx.send(password);
            let timer = Box::new(slint::Timer::default());
            timer.start(
                slint::TimerMode::SingleShot,
                Duration::from_millis(50),
                move || {
                    let _ = slint::quit_event_loop();
                },
            );
            timers.borrow_mut().push(timer);
        }
    };

    dialog.on_accepted(do_confirm.clone());
    dialog.on_ok_clicked(do_confirm);

    dialog.on_cancel_clicked({
        let dlg_weak = dlg_weak.clone();
        let timers = pending_timers.clone();
        move || {
            if let Some(dlg) = dlg_weak.upgrade() {
                dlg.hide().ok();
            }
            let _ = tx.send(String::new());
            let timer = Box::new(slint::Timer::default());
            timer.start(
                slint::TimerMode::SingleShot,
                Duration::from_millis(50),
                move || {
                    let _ = slint::quit_event_loop();
                },
            );
            timers.borrow_mut().push(timer);
        }
    });

    dialog.show()?;
    slint::run_event_loop()?;

    drop(pending_timers);

    let mut password = rx
        .recv()
        .map_err(|_| anyhow::anyhow!("Password dialog closed"))?;
    if password.is_empty() {
        zero_string(&mut password);
        anyhow::bail!("Password dialog dismissed");
    }
    let buf = PasswordBuf::new(&password)?;
    zero_string(&mut password);
    Ok(buf)
}

fn prompt_set_password() -> anyhow::Result<PasswordBuf> {
    if has_wayland() {
        prompt_set_password_gui()
    } else {
        prompt_set_password_tty()
    }
}

fn prompt_set_password_tty() -> anyhow::Result<PasswordBuf> {
    let pass = read_password_tty("Enter new main key password")?;
    let confirm = read_password_tty("Confirm new main key password")?;
    if !constant_time_eq(pass.as_bytes(), confirm.as_bytes()) {
        anyhow::bail!("Passwords do not match");
    }
    if pass.is_empty() {
        anyhow::bail!("Password cannot be empty");
    }
    Ok(pass)
}

/// Constant-time byte comparison to prevent timing side-channels
/// on password verification.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn prompt_set_password_gui() -> anyhow::Result<PasswordBuf> {
    slint::set_xdg_app_id(slint::SharedString::from("cybercuris"))?;

    // Collect timers from all loop iterations so we can drop them
    // cleanly instead of leaking them via Box::leak.
    let pending_timers: std::rc::Rc<
        std::cell::RefCell<Vec<Box<slint::Timer>>>,
    > = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));

    loop {
        let dialog = ui::SetPasswordDialog::new()?;
        let (tx, rx) = std::sync::mpsc::channel();

        let dlg_weak = dialog.as_weak();
        let do_confirm = {
            let dlg_weak = dlg_weak.clone();
            let tx = tx.clone();
            let timers = pending_timers.clone();
            move || {
                let (p1, p2) = if let Some(dlg) = dlg_weak.upgrade() {
                    let p1 = dlg.get_password1().to_string();
                    let p2 = dlg.get_password2().to_string();
                    dlg.hide().ok();
                    (p1, p2)
                } else {
                    (String::new(), String::new())
                };
                let _ = tx.send((p1, p2));
                let timer = Box::new(slint::Timer::default());
                timer.start(
                    slint::TimerMode::SingleShot,
                    Duration::from_millis(50),
                    move || {
                        let _ = slint::quit_event_loop();
                    },
                );
                timers.borrow_mut().push(timer);
            }
        };

        dialog.on_accepted(do_confirm.clone());
        dialog.on_ok_clicked(do_confirm);

        dialog.on_cancel_clicked({
            let dlg_weak = dlg_weak.clone();
            let timers = pending_timers.clone();
            move || {
                if let Some(dlg) = dlg_weak.upgrade() {
                    dlg.hide().ok();
                }
                let _ = tx.send((String::new(), String::new()));
                let timer = Box::new(slint::Timer::default());
                timer.start(
                    slint::TimerMode::SingleShot,
                    Duration::from_millis(50),
                    move || {
                        let _ = slint::quit_event_loop();
                    },
                );
                timers.borrow_mut().push(timer);
            }
        });

        dialog.show()?;
        slint::run_event_loop()?;

        let (mut p1, mut p2) = rx
            .recv()
            .map_err(|_| anyhow::anyhow!("Password dialog closed"))?;

        if p1.is_empty() && p2.is_empty() {
            zero_string(&mut p1);
            zero_string(&mut p2);
            anyhow::bail!("Password setup dismissed");
        }

        if !constant_time_eq(p1.as_bytes(), p2.as_bytes()) {
            eprintln!("Passwords do not match.");
            zero_string(&mut p1);
            zero_string(&mut p2);
            continue;
        }

        if p1.is_empty() {
            eprintln!("Password cannot be empty.");
            zero_string(&mut p1);
            zero_string(&mut p2);
            continue;
        }

        let buf = PasswordBuf::new(&p1)?;
        zero_string(&mut p2);
        zero_string(&mut p1);
        return Ok(buf);
    }
}

fn unlock_key_with_init(
    keystore: &Keystore,
    cached: &Arc<Mutex<CachedKey>>,
) -> anyhow::Result<()> {
    if check_and_reset_signal() {
        cached.lock().unwrap().drop_key();
    }

    {
        let c = cached.lock().unwrap();
        if c.is_valid() {
            return Ok(());
        }
    }

    if !keystore.is_initialized() {
        let password = prompt_set_password()?;
        keystore.init_main_key(&password)?;
    }

    loop {
        let password = prompt_unlock_password()?;
        if password.is_empty() {
            anyhow::bail!("No password provided");
        }
        match keystore.load_main_key(&password) {
            Ok(guard) => {
                cached.lock().unwrap().set(guard);
                return Ok(());
            }
            Err(e) => {
                eprintln!("Wrong password: {e:#}");
            }
        }
    }
}

fn aes_password_key(cached: &Arc<Mutex<CachedKey>>) -> Option<[u8; 32]> {
    let c = cached.lock().unwrap();
    c.as_slice().map(keystore::password_aes_key_from_main_key)
}

fn unix_time() -> anyhow::Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock before Unix epoch")?
        .as_secs())
}

fn with_main_key<F, T>(cached: &Arc<Mutex<CachedKey>>, f: F) -> Option<T>
where
    F: FnOnce(&[u8]) -> T,
{
    let c = cached.lock().unwrap();
    c.as_slice().map(f)
}

fn main() -> anyhow::Result<()> {
    let mut pipe_fds = [0i32; 2];
    if unsafe { libc::pipe(pipe_fds.as_mut_ptr()) } != 0 {
        anyhow::bail!(
            "failed to create signal pipe: {}",
            std::io::Error::last_os_error()
        );
    }
    unsafe {
        SIGUSR1_PIPE_READ = pipe_fds[0];
    }
    setup_signal_handler(pipe_fds[1]);

    let matches = Command::new("cybercuris")
        .about("Linux password manager")
        .arg(
            Arg::new("tty")
                .short('t')
                .long("tty")
                .action(ArgAction::SetTrue)
                .help("Force TTY password input mode")
                .global(true),
        )
        .subcommand(
            Command::new("init").about("Initialize the main key").arg(
                Arg::new("force")
                    .short('f')
                    .long("force")
                    .action(ArgAction::SetTrue)
                    .help("Force reinitialization even if already initialized"),
            ),
        )
        .subcommand(
            Command::new("store").about("Store a password").arg(
                Arg::new("NAME")
                    .required(true)
                    .index(1)
                    .help("Password name"),
            ),
        )
        .subcommand(
            Command::new("store-totp")
                .about("Store a TOTP secret")
                .arg(Arg::new("NAME").required(true).index(1).help("TOTP name"))
                .arg(
                    Arg::new("algorithm")
                        .short('a')
                        .long("algorithm")
                        .value_parser(["sha1", "sha256", "sha512"])
                        .default_value("sha1")
                        .help("HMAC hash algorithm (sha1, sha256, sha512)"),
                )
                .arg(
                    Arg::new("digits")
                        .short('d')
                        .long("digits")
                        .value_parser(clap::value_parser!(u8).range(6..=8))
                        .default_value("6")
                        .help("Number of OTP digits (6-8)"),
                )
                .arg(
                    Arg::new("period")
                        .short('p')
                        .long("period")
                        .value_parser(clap::value_parser!(u32).range(1..=3600))
                        .default_value("30")
                        .help("Time step in seconds"),
                )
                .arg(
                    Arg::new("raw")
                        .long("raw")
                        .action(ArgAction::SetTrue)
                        .help(
                            "Treat the secret as raw bytes instead of base32",
                        ),
                ),
        )
        .subcommand(
            Command::new("get")
                .about(
                    "Retrieve a password, or generate a TOTP, and print it to \
                     stdout",
                )
                .arg(
                    Arg::new("NAME")
                        .required(true)
                        .index(1)
                        .help("Password or TOTP name"),
                ),
        )
        .subcommand(
            Command::new("clip")
                .about(
                    "Copy a password, or generate and copy a TOTP, to the \
                     Wayland clipboard",
                )
                .arg(
                    Arg::new("NAME")
                        .required(true)
                        .index(1)
                        .help("Password or TOTP name"),
                ),
        )
        .subcommand(
            Command::new("list").about("List stored password and TOTP names"),
        )
        .subcommand(Command::new("backup").about(
            "Export all passwords and TOTPs as an encrypted YAML backup to \
             stdout",
        ))
        .subcommand(
            Command::new("restore")
                .about(
                    "Restore passwords and TOTPs from an encrypted YAML \
                     backup on stdin",
                )
                .arg(
                    Arg::new("force")
                        .short('f')
                        .long("force")
                        .action(ArgAction::SetTrue)
                        .help("Force restore even if data already exists"),
                ),
        )
        .get_matches();

    if matches.get_flag("tty") {
        FORCE_TTY.store(true, Ordering::Relaxed);
    }

    match matches.subcommand() {
        None => {
            // No subcommand: launch GUI if WAYLAND_DISPLAY is set,
            // otherwise print help.
            if has_wayland() {
                // Check for existing instance — if found, tell it to
                // show its window and exit.
                if single_instance::try_activate_existing() {
                    return Ok(());
                }
                run_gui()
            } else {
                let mut cmd = Command::new("cybercuris")
                    .about("Linux password manager")
                    .arg_required_else_help(true);
                cmd.print_help()?;
                Ok(())
            }
        }
        Some(("init", sub_m)) => cli_init(sub_m),
        Some(("store", sub_m)) => cli_store(sub_m),
        Some(("store-totp", sub_m)) => cli_store_totp(sub_m),
        Some(("get", sub_m)) => cli_get(sub_m),
        Some(("clip", sub_m)) => cli_clip(sub_m),
        Some(("list", _)) => cli_list(),
        Some(("backup", _)) => cli_backup(),
        Some(("restore", sub_m)) => cli_restore(sub_m),
        Some((cmd, _)) => {
            anyhow::bail!("Unknown command: {cmd}");
        }
    }
}

fn read_password(name: &str) -> anyhow::Result<PasswordBuf> {
    eprint!("Password for {name}: ");
    io::stderr().flush().ok();
    let mut pass = String::new();
    io::stdin()
        .read_line(&mut pass)
        .context("reading password from stdin")?;
    let mut pass = pass.trim_end_matches(&['\n', '\r'][..]).to_owned();
    let buf = PasswordBuf::new(&pass)?;
    zero_string(&mut pass);
    Ok(buf)
}

fn cli_init(matches: &clap::ArgMatches) -> anyhow::Result<()> {
    FORCE_TTY.store(true, Ordering::Relaxed);
    let keystore = Keystore::new()?;

    if keystore.is_initialized() && !matches.get_flag("force") {
        println!("Password store already initialized.");
        println!(
            "Use --force to reinitialize (will overwrite existing main key)."
        );
        return Ok(());
    }

    let password = prompt_set_password_tty()?;
    keystore.init_main_key(&password)?;
    println!("Main key initialized.");
    Ok(())
}

fn cli_store(matches: &clap::ArgMatches) -> anyhow::Result<()> {
    FORCE_TTY.store(true, Ordering::Relaxed);
    let name = matches.get_one::<String>("NAME").unwrap();
    let keystore = Keystore::new()?;
    let cached: Arc<Mutex<CachedKey>> = Arc::new(Mutex::new(CachedKey::new(
        settings::Settings::load().timeout(),
    )));

    unlock_key_with_init(&keystore, &cached)?;

    let password = read_password(name)?;

    let stored = with_main_key(&cached, |mk| {
        keystore.store_password(name, password.as_bytes(), mk)
    });

    match stored {
        Some(Ok(())) => {
            println!("Stored password for {name}.");
            Ok(())
        }
        Some(Err(e)) => {
            anyhow::bail!("Failed to store password for {name}: {e:#}")
        }
        None => {
            anyhow::bail!("Key expired — please unlock again")
        }
    }
}

fn cli_store_totp(matches: &clap::ArgMatches) -> anyhow::Result<()> {
    FORCE_TTY.store(true, Ordering::Relaxed);
    let name = matches.get_one::<String>("NAME").unwrap();
    let algorithm = matches
        .get_one::<String>("algorithm")
        .unwrap()
        .parse::<totp::TotpAlgorithm>()?;
    let digits = *matches.get_one::<u8>("digits").unwrap();
    let period = *matches.get_one::<u32>("period").unwrap();
    let raw = matches.get_flag("raw");
    let params = TotpParams {
        algorithm,
        digits,
        period,
    };
    params.validate()?;

    let keystore = Keystore::new()?;
    let cached: Arc<Mutex<CachedKey>> = Arc::new(Mutex::new(CachedKey::new(
        settings::Settings::load().timeout(),
    )));

    unlock_key_with_init(&keystore, &cached)?;

    let secret_buf =
        read_password_tty("Enter TOTP secret (base32 or otpauth:// URI)")?;
    let (mut secret, params) = totp::resolve_secret(&secret_buf, params, raw)?;
    drop(secret_buf);

    let stored = with_main_key(&cached, |mk| {
        keystore.store_totp(name, &secret, &params, mk)
    });
    unsafe { clear_memory(&mut secret) };

    match stored {
        Some(Ok(())) => {
            println!("Stored TOTP for {name}.");
            Ok(())
        }
        Some(Err(e)) => {
            anyhow::bail!("Failed to store TOTP for {name}: {e:#}")
        }
        None => {
            anyhow::bail!("Key expired — please unlock again")
        }
    }
}

fn cli_get(matches: &clap::ArgMatches) -> anyhow::Result<()> {
    FORCE_TTY.store(true, Ordering::Relaxed);
    let name = matches.get_one::<String>("NAME").unwrap();
    let keystore = Keystore::new()?;

    let is_totp = keystore.has_totp(name);
    if !is_totp && !keystore.has_password(name) {
        anyhow::bail!("Password not found: {name}");
    }
    let cached: Arc<Mutex<CachedKey>> = Arc::new(Mutex::new(CachedKey::new(
        settings::Settings::load().timeout(),
    )));

    unlock_key_with_init(&keystore, &cached)?;

    if is_totp {
        let ciphertext = keystore.read_totp_ciphertext(name)?;
        let plain = with_main_key(&cached, |mk| {
            keystore::decrypt_with_main_key(mk, &ciphertext)
        })
        .ok_or_else(|| {
            anyhow::anyhow!("Key expired — please unlock again")
        })??;
        let (params, secret) = totp::decode_entry(plain.as_slice())?;
        let mut code = totp::generate_totp(secret, &params, unix_time()?)?;
        drop(plain);

        let mut stdout = io::stdout().lock();
        stdout.write_all(code.as_bytes())?;
        stdout.write_all(b"\n")?;
        stdout.flush()?;
        zero_string(&mut code);
        return Ok(());
    }

    let ciphertext = keystore.read_password_ciphertext(name)?;
    let plain = match with_main_key(&cached, |mk| {
        keystore::decrypt_with_main_key(mk, &ciphertext)
    }) {
        Some(Ok(guard)) => guard,
        Some(Err(e)) => anyhow::bail!("Failed to decrypt password: {e:#}"),
        None => anyhow::bail!("Key expired — please unlock again"),
    };

    let mut stdout = io::stdout().lock();
    stdout.write_all(plain.as_slice())?;
    stdout.write_all(b"\n")?;
    stdout.flush()?;
    Ok(())
}

fn cli_clip(matches: &clap::ArgMatches) -> anyhow::Result<()> {
    FORCE_TTY.store(true, Ordering::Relaxed);
    let name = matches.get_one::<String>("NAME").unwrap();
    // Fail fast (before prompting for the main password) if a clipboard
    // manager would capture the plaintext and consume the single paste.
    if clipboard::probe_clipboard_manager()? {
        anyhow::bail!("{}", clipboard::CLIPBOARD_MANAGER_ERROR);
    }
    let keystore = Keystore::new()?;
    let cached: Arc<Mutex<CachedKey>> = Arc::new(Mutex::new(CachedKey::new(
        settings::Settings::load().timeout(),
    )));

    unlock_key_with_init(&keystore, &cached)?;

    let aes_key = aes_password_key(&cached)
        .ok_or_else(|| anyhow::anyhow!("Failed to get AES key"))?;

    if keystore.has_totp(name) {
        let ciphertext = keystore.read_totp_ciphertext(name)?;
        let plain = with_main_key(&cached, |mk| {
            keystore::decrypt_with_main_key(mk, &ciphertext)
        })
        .ok_or_else(|| {
            anyhow::anyhow!("Key expired — please unlock again")
        })??;
        let (params, secret) = totp::decode_entry(plain.as_slice())?;
        let mut code = totp::generate_totp(secret, &params, unix_time()?)?;
        let otp_ciphertext =
            keystore::encrypt_with_aes_key(&aes_key, code.as_bytes())?;
        zero_string(&mut code);
        drop(plain);

        let clipboard = clipboard::spawn_clipboard_thread(aes_key)?;
        clipboard.hold_and_wait(otp_ciphertext);
        println!("Copied {name} TOTP to clipboard.");
        return Ok(());
    }

    let ciphertext = keystore.read_password_ciphertext(name)?;
    let clipboard = clipboard::spawn_clipboard_thread(aes_key)?;
    clipboard.hold_and_wait(ciphertext);
    println!("Copied {name} to clipboard.");
    Ok(())
}

fn cli_list() -> anyhow::Result<()> {
    let keystore = Keystore::new()?;
    let passwords = keystore.list_passwords()?;
    let totps = keystore.list_totps()?;
    for name in &passwords {
        println!("{name}");
    }
    for name in &totps {
        println!("{name} (TOTP)");
    }
    if passwords.is_empty() && totps.is_empty() {
        println!("(no passwords stored)");
    }
    Ok(())
}

fn cli_backup() -> anyhow::Result<()> {
    FORCE_TTY.store(true, Ordering::Relaxed);
    let keystore = Keystore::new()?;
    let settings = settings::Settings::load();
    backup::backup(&keystore, &settings)
}

fn cli_restore(matches: &clap::ArgMatches) -> anyhow::Result<()> {
    FORCE_TTY.store(true, Ordering::Relaxed);
    let keystore = Keystore::new()?;
    let force = matches.get_flag("force");
    backup::restore(&keystore, force)
}

fn run_gui() -> anyhow::Result<()> {
    let keystore = Arc::new(Keystore::new()?);
    let settings = Rc::new(RefCell::new(settings::Settings::load()));
    let cached: Arc<Mutex<CachedKey>> =
        Arc::new(Mutex::new(CachedKey::new(settings.borrow().timeout())));
    let clipboard: Arc<Mutex<Option<clipboard::ClipboardHandle>>> =
        Arc::new(Mutex::new(None));
    let all_entries: Arc<Mutex<Vec<ui::EntryInfo>>> =
        Arc::new(Mutex::new(Vec::new()));
    // Detect a clipboard manager up front, before any password is held.
    // If one is active it would capture the plaintext and consume the
    // single paste, so we block copying and surface a clear message.
    let clipboard_blocked =
        matches!(clipboard::probe_clipboard_manager(), Ok(true));
    // Holds the inactivity timer so it lives for the entire GUI session
    // without being leaked.
    let mut _inactivity_timer: Option<Box<slint::Timer>> = None;

    let win = ui::MainWindow::new()?;
    slint::set_xdg_app_id(slint::SharedString::from("cybercuris"))?;

    win.set_locked(true);
    win.set_needs_init(!keystore.is_initialized());
    win.set_quit_shortcut_key(settings.borrow().quit_key.as_str().into());
    win.set_hide_shortcut_key(settings.borrow().hide_key.as_str().into());
    win.set_settings_timeout_minutes(
        (settings.borrow().unlock_timeout_secs / 60)
            .to_string()
            .into(),
    );

    {
        let settings = settings.clone();
        let cached = cached.clone();
        let win_weak = win.as_weak();
        win.on_save_settings(move |timeout_min, quit_key, hide_key| {
            let Some(win) = win_weak.upgrade() else {
                return;
            };
            let minutes: u64 = match timeout_min.trim().parse() {
                Ok(n) if n > 0 => n,
                _ => {
                    win.set_status(
                        "Invalid timeout: enter minutes > 0.".into(),
                    );
                    return;
                }
            };
            let quit_key = quit_key.trim().to_lowercase();
            let hide_key = hide_key.trim().to_lowercase();
            if quit_key.chars().count() != 1 || hide_key.chars().count() != 1 {
                win.set_status("Shortcut must be a single character.".into());
                return;
            }
            if quit_key == hide_key {
                win.set_status("Shortcuts must differ.".into());
                return;
            }
            {
                let mut s = settings.borrow_mut();
                s.unlock_timeout_secs = minutes * 60;
                s.quit_key = quit_key.clone();
                s.hide_key = hide_key.clone();
                if let Err(e) = s.save() {
                    win.set_status(
                        format!("Settings save error: {e:#}").into(),
                    );
                    return;
                }
            }
            cached
                .lock()
                .unwrap()
                .set_timeout(Duration::from_secs(minutes * 60));
            win.set_quit_shortcut_key(quit_key.as_str().into());
            win.set_hide_shortcut_key(hide_key.as_str().into());
            win.set_settings_timeout_minutes(minutes.to_string().into());
            win.set_status("Settings saved.".into());
        });
    }

    {
        let keystore = keystore.clone();
        let settings = settings.clone();
        let win_weak = win.as_weak();
        win.on_backup_pressed(move || {
            let Some(win) = win_weak.upgrade() else {
                return;
            };
            let yaml =
                match backup::backup_to_string(&keystore, &settings.borrow()) {
                    Ok(y) => y,
                    Err(e) => {
                        win.set_status(format!("Backup error: {e:#}").into());
                        return;
                    }
                };
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default();
            let secs = now.as_secs();
            // Use chrono-style decomposition to build a timestamp string
            // without pulling in a chrono dependency.
            let days = secs / 86400;
            let (year, month, day) = civil_from_days(days as i64);
            let remaining = secs % 86400;
            let hour = remaining / 3600;
            let minute = (remaining % 3600) / 60;
            let second = remaining % 60;
            let filename = format!(
                "cybercuris-backup-{}-{:02}-{:02}-{:02}-{:02}-{:02}.yaml",
                year, month, day, hour, minute, second
            );
            let path = match rfd::FileDialog::new()
                .set_title("Save Backup")
                .set_file_name(&filename)
                .add_filter("YAML", &["yaml", "yml"])
                .save_file()
            {
                Some(p) => p,
                None => {
                    win.set_status("Backup cancelled.".into());
                    return;
                }
            };
            match std::fs::write(&path, yaml.as_bytes()) {
                Ok(()) => {
                    win.set_status(
                        format!("Backed up to {}", path.display()).into(),
                    );
                }
                Err(e) => {
                    win.set_status(format!("Backup write error: {e}").into());
                }
            }
        });
    }

    {
        let keystore = keystore.clone();
        let settings = settings.clone();
        let cached = cached.clone();
        let clipboard = clipboard.clone();
        let all_entries = all_entries.clone();
        let win_weak = win.as_weak();
        win.on_restore_pressed(move || {
            let Some(win) = win_weak.upgrade() else {
                return;
            };
            let path = match rfd::FileDialog::new()
                .set_title("Open Backup File")
                .add_filter("YAML", &["yaml", "yml"])
                .pick_file()
            {
                Some(p) => p,
                None => {
                    win.set_status("Restore cancelled.".into());
                    return;
                }
            };
            let yaml_str = match std::fs::read_to_string(&path) {
                Ok(s) => s,
                Err(e) => {
                    win.set_status(format!("Restore read error: {e}").into());
                    return;
                }
            };
            match backup::restore_from_str(&keystore, &yaml_str, true) {
                Ok(()) => {
                    // Reload settings from disk (written by restore).
                    let s = settings::Settings::load();
                    cached.lock().unwrap().set_timeout(s.timeout());
                    win.set_quit_shortcut_key(s.quit_key.as_str().into());
                    win.set_hide_shortcut_key(s.hide_key.as_str().into());
                    win.set_settings_timeout_minutes(
                        (s.unlock_timeout_secs / 60).to_string().into(),
                    );
                    *settings.borrow_mut() = s;
                    // Lock the current session since data changed.
                    cached.lock().unwrap().drop_key();
                    *clipboard.lock().unwrap() = None;
                    all_entries.lock().unwrap().clear();
                    win.set_locked(true);
                    win.set_status(
                        format!(
                            "Restored from {}. Please unlock.",
                            path.display()
                        )
                        .into(),
                    );
                }
                Err(e) => {
                    win.set_status(format!("Restore error: {e:#}").into());
                }
            }
        });
    }

    let tray = ui::CybercurisTray::new()?;

    {
        let win_weak = win.as_weak();
        tray.on_show_window(move || {
            if let Some(win) = win_weak.upgrade() {
                win.set_filter_text("".into());
                win.invoke_filter_changed("".into());
                let _ = win.show();
            }
        });
    }

    {
        let cached_clone = cached.clone();
        tray.on_quit(move || {
            cached_clone.lock().unwrap().drop_key();
            let _ = slint::quit_event_loop();
        });
    }

    // Unlock callback — offload PBKDF2 to a background thread so the
    // UI stays responsive while the 600k-iteration key derivation runs.
    {
        let keystore = keystore.clone();
        let cached = cached.clone();
        let clipboard = clipboard.clone();
        let all_entries = all_entries.clone();
        let win_weak = win.as_weak();
        win.on_unlock_password(move |password| {
            // Inform the user that work is in progress.
            if let Some(win) = win_weak.upgrade() {
                win.set_status("Unlocking...".into());
            }
            let password = password.to_string();
            let win_weak = win_weak.clone();
            let keystore = keystore.clone();
            let cached = cached.clone();
            let clipboard = clipboard.clone();
            let all_entries = all_entries.clone();

            let _ = thread::spawn(std::panic::AssertUnwindSafe(move || {
                let result = std::panic::catch_unwind(
                    std::panic::AssertUnwindSafe(|| -> anyhow::Result<()> {
                        let guard = keystore.load_main_key(&password)?;
                        let aes_key = keystore::password_aes_key_from_main_key(
                            guard.as_slice(),
                        );
                        let handle =
                            clipboard::spawn_clipboard_thread(aes_key)?;
                        let entries =
                            list_entries(&keystore).unwrap_or_default();
                        let _ = win_weak.upgrade_in_event_loop(move |win| {
                            *clipboard.lock().unwrap() = Some(handle);
                            cached.lock().unwrap().set(guard);
                            win.set_locked(false);
                            win.set_status("".into());
                            *all_entries.lock().unwrap() = entries.clone();
                            win.set_entries(slint::ModelRc::new(
                                slint::VecModel::from(entries),
                            ));
                            win.set_selected_index(0);
                        });
                        Ok(())
                    }),
                );

                if let Err(e) = result {
                    let msg = match e.downcast::<String>() {
                        Ok(s) => *s,
                        Err(e) => format!("Unlock panic: {e:?}"),
                    };
                    let _ = win_weak.upgrade_in_event_loop(move |win| {
                        win.set_status(format!("Unlock error: {msg}").into());
                    });
                    return;
                }

                if let Err(e) = result.unwrap() {
                    let _ = win_weak.upgrade_in_event_loop(move |win| {
                        win.set_status(format!("Wrong password: {e:#}").into());
                    });
                }
            }));
        });
    }

    // Set init password callback — offload PBKDF2 to a background
    // thread so the UI stays responsive during key derivation.
    {
        let keystore = keystore.clone();
        let cached = cached.clone();
        let clipboard = clipboard.clone();
        let win_weak = win.as_weak();
        win.on_set_init_password(move |p1, p2| {
            let Some(win) = win_weak.upgrade() else {
                return;
            };
            if p1 != p2 {
                win.set_status("Passwords do not match.".into());
                return;
            }
            if p1.is_empty() {
                win.set_status("Password cannot be empty.".into());
                return;
            }
            win.set_status("Initializing...".into());
            let password = p1.to_string();
            let win_weak = win_weak.clone();
            let keystore = keystore.clone();
            let cached = cached.clone();
            let clipboard = clipboard.clone();

            let _ = thread::spawn(std::panic::AssertUnwindSafe(move || {
                let result = std::panic::catch_unwind(
                    std::panic::AssertUnwindSafe(|| -> anyhow::Result<()> {
                        keystore.init_main_key(&password)?;
                        let guard = keystore.load_main_key(&password)?;
                        let aes_key = keystore::password_aes_key_from_main_key(
                            guard.as_slice(),
                        );
                        let handle =
                            clipboard::spawn_clipboard_thread(aes_key)?;
                        let _ = win_weak.upgrade_in_event_loop(move |win| {
                            *clipboard.lock().unwrap() = Some(handle);
                            cached.lock().unwrap().set(guard);
                            win.set_needs_init(false);
                            win.set_locked(false);
                            win.set_status("".into());
                        });
                        Ok(())
                    }),
                );

                if let Err(e) = result {
                    let msg = match e.downcast::<String>() {
                        Ok(s) => *s,
                        Err(e) => format!("Init panic: {e:?}"),
                    };
                    let _ = win_weak.upgrade_in_event_loop(move |win| {
                        win.set_status(format!("Init error: {msg}").into());
                    });
                    return;
                }

                if let Err(e) = result.unwrap() {
                    let _ = win_weak.upgrade_in_event_loop(move |win| {
                        win.set_status(format!("Load error: {e:#}").into());
                    });
                }
            }));
        });
    }

    // Lock callback
    {
        let cached = cached.clone();
        let clipboard = clipboard.clone();
        let win_weak = win.as_weak();
        win.on_lock(move || {
            cached.lock().unwrap().drop_key();
            *clipboard.lock().unwrap() = None;
            if let Some(win) = win_weak.upgrade() {
                win.set_locked(true);
                win.set_status("".into());
                win.window().hide().ok();
            }
        });
    }

    let app = Rc::new(RefCell::new(App {
        keystore: keystore.clone(),
        clipboard: clipboard.clone(),
        cached: cached.clone(),
        entries: Vec::new(),
        clipboard_blocked,
    }));

    {
        let all_entries = all_entries.clone();
        let win_weak = win.as_weak();
        win.on_filter_changed(move |text| {
            let Some(win) = win_weak.upgrade() else {
                return;
            };
            let all = all_entries.lock().unwrap();
            let filtered: Vec<ui::EntryInfo> = if text.is_empty() {
                all.clone()
            } else {
                all.iter()
                    .filter(|e| {
                        e.name.to_lowercase().contains(&text.to_lowercase())
                    })
                    .cloned()
                    .collect()
            };
            win.set_entries(slint::ModelRc::new(slint::VecModel::from(
                filtered,
            )));
            win.set_selected_index(0);
        });
    }

    {
        let app = app.clone();
        let win_weak = win.as_weak();
        let all_entries = all_entries.clone();
        win.on_store_password(move |name, password| {
            let Some(win) = win_weak.upgrade() else {
                return false;
            };
            let mut app = app.borrow_mut();
            let stored = store_password(
                &mut app,
                &win,
                name.as_str(),
                password.as_str(),
            );
            *all_entries.lock().unwrap() = app.entries.clone();
            stored
        });
    }

    {
        let app = app.clone();
        let win_weak = win.as_weak();
        let all_entries = all_entries.clone();
        win.on_store_totp(move |name, secret, algorithm, digits, period| {
            let Some(win) = win_weak.upgrade() else {
                return false;
            };
            let mut app = app.borrow_mut();
            let stored = store_totp(
                &mut app,
                &win,
                name.as_str(),
                secret.as_str(),
                algorithm.as_str(),
                digits.as_str(),
                period.as_str(),
            );
            *all_entries.lock().unwrap() = app.entries.clone();
            stored
        });
    }

    {
        let win_weak = win.as_weak();
        win.on_totp_secret_changed(move |secret| {
            let Some(win) = win_weak.upgrade() else {
                return;
            };
            match totp::parse_otpauth_uri(secret.as_str()) {
                Ok(uri) => {
                    let index = match uri.params.algorithm {
                        TotpAlgorithm::Sha1 => 0,
                        TotpAlgorithm::Sha256 => 1,
                        TotpAlgorithm::Sha512 => 2,
                    };
                    win.set_add_algorithm_index(index);
                    win.set_add_digits(uri.params.digits.to_string().into());
                    win.set_add_period(uri.params.period.to_string().into());
                    win.set_add_uri_detected(true);
                }
                Err(_) => {
                    win.set_add_uri_detected(false);
                }
            }
        });
    }

    {
        let app = app.clone();
        let win_weak = win.as_weak();
        let all_entries = all_entries.clone();
        win.on_edit_password(move |old_name, new_name, password| {
            let Some(win) = win_weak.upgrade() else {
                return;
            };
            let mut app = app.borrow_mut();
            edit_password(
                &mut app,
                &win,
                old_name.as_str(),
                new_name.as_str(),
                password.as_str(),
            );
            *all_entries.lock().unwrap() = app.entries.clone();
        });
    }

    {
        let app = app.clone();
        let win_weak = win.as_weak();
        let all_entries = all_entries.clone();
        win.on_edit_totp(
            move |old_name, new_name, secret, algorithm, digits, period| {
                let Some(win) = win_weak.upgrade() else {
                    return;
                };
                let params = if secret.is_empty() {
                    None
                } else if totp::is_otpauth_uri(secret.as_str()) {
                    // The otpauth URI carries its own algorithm/digits/period;
                    // this fallback is replaced by the parsed URI values.
                    Some(TotpParams {
                        algorithm: TotpAlgorithm::Sha1,
                        digits: 6,
                        period: 30,
                    })
                } else {
                    match parse_totp_params(
                        algorithm.as_str(),
                        digits.as_str(),
                        period.as_str(),
                    ) {
                        Ok(p) => Some(p),
                        Err(e) => {
                            win.set_status(format!("{e:#}").into());
                            return;
                        }
                    }
                };
                let mut app = app.borrow_mut();
                edit_totp(
                    &mut app,
                    &win,
                    old_name.as_str(),
                    new_name.as_str(),
                    secret.as_str(),
                    params,
                );
                *all_entries.lock().unwrap() = app.entries.clone();
            },
        );
    }

    {
        let app = app.clone();
        let win_weak = win.as_weak();
        win.on_copy_password(move |name| {
            let Some(win) = win_weak.upgrade() else {
                return;
            };
            let mut app = app.borrow_mut();
            // Keep the window visible when copy is blocked so the user
            // can read the clipboard-manager warning.
            if copy_password(&mut app, &win, name.as_str()) {
                win.window().hide().ok();
            }
        });
    }

    {
        let app = app.clone();
        let win_weak = win.as_weak();
        win.on_show_totp(move |name| {
            let Some(win) = win_weak.upgrade() else {
                return;
            };
            let mut app = app.borrow_mut();
            show_totp(&mut app, &win, name.as_str());
        });
    }

    {
        let app = app.clone();
        let win_weak = win.as_weak();
        let all_entries = all_entries.clone();
        win.on_remove_password(move |name| {
            let Some(win) = win_weak.upgrade() else {
                return;
            };
            let mut app = app.borrow_mut();
            remove_password(&mut app, &win, name.as_str());
            *all_entries.lock().unwrap() = app.entries.clone();
        });
    }

    {
        let app = app.clone();
        let win_weak = win.as_weak();
        let all_entries = all_entries.clone();
        win.on_refresh(move || {
            let Some(win) = win_weak.upgrade() else {
                return;
            };
            let mut app = app.borrow_mut();
            refresh(&mut app, &win);
            *all_entries.lock().unwrap() = app.entries.clone();
        });
    }

    {
        let win_weak = win.as_weak();
        win.on_hide_window(move || {
            if let Some(win) = win_weak.upgrade() {
                win.window().hide().ok();
            }
        });
    }

    {
        let cached_clone = cached.clone();
        win.on_exit(move || {
            cached_clone.lock().unwrap().drop_key();
            let _ = slint::quit_event_loop();
        });
    }

    win.window()
        .on_close_requested(|| slint::CloseRequestResponse::HideWindow);

    // Spawn a thread that blocks on the self-pipe read end.
    // When SIGUSR1 fires, the handler writes a byte, waking this
    // thread which dispatches the full lock action via
    // slint::invoke_from_event_loop — zero polling, instant response.
    {
        let cached = cached.clone();
        let clipboard = clipboard.clone();
        let win_weak = win.as_weak();
        let pipe_read = unsafe { SIGUSR1_PIPE_READ };
        thread::spawn(move || {
            let mut buf = [0u8; 64];
            loop {
                let n = unsafe {
                    libc::read(
                        pipe_read,
                        buf.as_mut_ptr() as *mut libc::c_void,
                        buf.len(),
                    )
                };
                if n <= 0 {
                    break;
                }
                let _ = slint::invoke_from_event_loop({
                    let cached = cached.clone();
                    let clipboard = clipboard.clone();
                    let win_weak = win_weak.clone();
                    move || {
                        cached.lock().unwrap().drop_key();
                        *clipboard.lock().unwrap() = None;
                        if let Some(win) = win_weak.upgrade() {
                            win.set_locked(true);
                            win.set_status("".into());
                            win.window().hide().ok();
                        }
                    }
                });
            }
        });
    }

    // Auto-lock after 30 minutes of inactivity: periodically check
    // whether the cached key has expired and trigger a lock if so.
    {
        let cached = cached.clone();
        let clipboard = clipboard.clone();
        let win_weak = win.as_weak();
        let timer = Box::new(slint::Timer::default());
        timer.start(
            slint::TimerMode::Repeated,
            Duration::from_secs(30),
            move || {
                if cached.lock().unwrap().is_expired() {
                    cached.lock().unwrap().drop_key();
                    *clipboard.lock().unwrap() = None;
                    if let Some(win) = win_weak.upgrade() {
                        win.set_locked(true);
                        win.set_status(
                            "Session expired — please unlock.".into(),
                        );
                        win.window().hide().ok();
                    }
                }
            },
        );
        _inactivity_timer = Some(timer);
    }

    // Start single-instance socket listener. When a second instance
    // launches, it will trigger this callback to show the main window.
    let _guard = single_instance::start_listener(Arc::new({
        let win_weak = win.as_weak();
        move || {
            if let Some(win) = win_weak.upgrade() {
                win.set_filter_text("".into());
                win.invoke_filter_changed("".into());
                let _ = win.show();
            }
        }
    }));

    if clipboard_blocked {
        win.set_status(clipboard::CLIPBOARD_MANAGER_ERROR.into());
    }
    win.show()?;
    // Signal the listener thread that the event loop is about to run,
    // so it can safely queue callbacks via slint::invoke_from_event_loop.
    _guard.set_event_loop_ready();
    slint::run_event_loop_until_quit()?;

    Ok(())
}

fn copy_password(app: &mut App, win: &ui::MainWindow, name: &str) -> bool {
    if app.clipboard_blocked {
        win.set_status(clipboard::CLIPBOARD_MANAGER_ERROR.into());
        return false;
    }

    if app.keystore.has_totp(name) {
        let ciphertext = match app.keystore.read_totp_ciphertext(name) {
            Ok(c) => c,
            Err(e) => {
                win.set_status(format!("Read error: {e:#}").into());
                return false;
            }
        };
        let otp_ciphertext = match generate_totp_ciphertext(app, &ciphertext) {
            Ok(c) => c,
            Err(e) => {
                win.set_status(format!("TOTP error: {e:#}").into());
                return false;
            }
        };
        if let Some(ref clip) = *app.clipboard.lock().unwrap() {
            clip.hold(otp_ciphertext);
            win.set_status(format!("Copied {name} TOTP to clipboard.").into());
            return true;
        }
        return false;
    }

    let ciphertext = match app.keystore.read_password_ciphertext(name) {
        Ok(c) => c,
        Err(e) => {
            win.set_status(format!("Read error: {e:#}").into());
            return false;
        }
    };

    if let Some(ref clip) = *app.clipboard.lock().unwrap() {
        clip.hold(ciphertext);
        win.set_status(format!("Copied {name} to clipboard.").into());
        return true;
    }
    false
}

fn generate_totp_plain(app: &App, ciphertext: &[u8]) -> anyhow::Result<String> {
    let c = app.cached.lock().unwrap();
    let mk = c
        .as_slice()
        .ok_or_else(|| anyhow::anyhow!("Key expired — please unlock again"))?;
    let plain = keystore::decrypt_with_main_key(mk, ciphertext)?;
    let (params, secret) = totp::decode_entry(plain.as_slice())?;
    totp::generate_totp(secret, &params, unix_time()?)
}

fn generate_totp_ciphertext(
    app: &App,
    ciphertext: &[u8],
) -> anyhow::Result<Vec<u8>> {
    let aes_key = {
        let c = app.cached.lock().unwrap();
        c.as_slice()
            .map(keystore::password_aes_key_from_main_key)
            .ok_or_else(|| {
                anyhow::anyhow!("Key expired — please unlock again")
            })?
    };
    let mut code = generate_totp_plain(app, ciphertext)?;
    let result = keystore::encrypt_with_aes_key(&aes_key, code.as_bytes());
    zero_string(&mut code);
    result
}

fn show_totp(app: &mut App, win: &ui::MainWindow, name: &str) {
    let ciphertext = match app.keystore.read_totp_ciphertext(name) {
        Ok(c) => c,
        Err(e) => {
            win.set_status(format!("Read error: {e:#}").into());
            return;
        }
    };
    let mut code = match generate_totp_plain(app, &ciphertext) {
        Ok(c) => c,
        Err(e) => {
            win.set_status(format!("TOTP error: {e:#}").into());
            return;
        }
    };
    let mut msg = format!("{name} TOTP: {code}");
    win.set_status(msg.clone().into());
    zero_string(&mut code);
    zero_string(&mut msg);
}

fn store_password(
    app: &mut App,
    win: &ui::MainWindow,
    name: &str,
    password: &str,
) -> bool {
    if name.is_empty() {
        win.set_status("Name cannot be empty.".into());
        return false;
    }

    if app.keystore.has_password(name) || app.keystore.has_totp(name) {
        win.set_status(
            format!("{name} already exists. Use Edit to change it.").into(),
        );
        return false;
    }

    let result = {
        let c = app.cached.lock().unwrap();
        match c.as_slice() {
            Some(mk) => {
                app.keystore.store_password(name, password.as_bytes(), mk)
            }
            None => return false,
        }
    };

    if let Err(e) = result {
        win.set_status(format!("Store error: {e:#}").into());
        return false;
    }

    refresh(app, win);
    win.set_status(format!("Stored {name}.").into());
    true
}

fn store_totp(
    app: &mut App,
    win: &ui::MainWindow,
    name: &str,
    secret: &str,
    algorithm: &str,
    digits: &str,
    period: &str,
) -> bool {
    if name.is_empty() {
        win.set_status("Name cannot be empty.".into());
        return false;
    }

    if app.keystore.has_totp(name) || app.keystore.has_password(name) {
        win.set_status(
            format!("{name} already exists. Use Edit to change it.").into(),
        );
        return false;
    }

    let params = match parse_totp_params(algorithm, digits, period) {
        Ok(p) => p,
        Err(e) => {
            win.set_status(format!("{e:#}").into());
            return false;
        }
    };
    let (mut secret, params) = match totp::resolve_secret(secret, params, false)
    {
        Ok(x) => x,
        Err(e) => {
            win.set_status(format!("Invalid secret: {e:#}").into());
            return false;
        }
    };

    let result = {
        let c = app.cached.lock().unwrap();
        match c.as_slice() {
            Some(mk) => app.keystore.store_totp(name, &secret, &params, mk),
            None => {
                unsafe { clear_memory(&mut secret) };
                return false;
            }
        }
    };
    unsafe { clear_memory(&mut secret) };

    if let Err(e) = result {
        win.set_status(format!("Store error: {e:#}").into());
        return false;
    }

    refresh(app, win);
    win.set_status(format!("Stored TOTP {name}.").into());
    true
}

fn edit_totp(
    app: &mut App,
    win: &ui::MainWindow,
    old_name: &str,
    new_name: &str,
    secret: &str,
    params: Option<TotpParams>,
) {
    if new_name.is_empty() {
        win.set_status("Name cannot be empty.".into());
        return;
    }

    if secret.is_empty() {
        if old_name != new_name
            && let Err(e) = app.keystore.rename_totp(old_name, new_name)
        {
            win.set_status(format!("Rename error: {e:#}").into());
            return;
        }
    } else {
        let Some(params) = params else {
            return;
        };
        let (mut secret, params) =
            match totp::resolve_secret(secret, params, false) {
                Ok(x) => x,
                Err(e) => {
                    win.set_status(format!("Invalid secret: {e:#}").into());
                    return;
                }
            };

        let result = {
            let c = app.cached.lock().unwrap();
            match c.as_slice() {
                Some(mk) => {
                    app.keystore.store_totp(new_name, &secret, &params, mk)
                }
                None => {
                    unsafe { clear_memory(&mut secret) };
                    return;
                }
            }
        };
        unsafe { clear_memory(&mut secret) };
        if let Err(e) = result {
            win.set_status(format!("Store error: {e:#}").into());
            return;
        }
        if old_name != new_name
            && let Err(e) = app.keystore.remove_totp(old_name)
        {
            win.set_status(format!("Remove error: {e:#}").into());
            return;
        }
    }

    refresh(app, win);
    win.set_status(format!("Updated {new_name}.").into());
}

fn parse_totp_params(
    algorithm: &str,
    digits: &str,
    period: &str,
) -> anyhow::Result<TotpParams> {
    let algorithm = algorithm.parse::<TotpAlgorithm>()?;
    let digits: u8 = digits.trim().parse().context("invalid digits")?;
    let period: u32 = period.trim().parse().context("invalid period")?;
    let params = TotpParams {
        algorithm,
        digits,
        period,
    };
    params.validate()?;
    Ok(params)
}

fn edit_password(
    app: &mut App,
    win: &ui::MainWindow,
    old_name: &str,
    new_name: &str,
    password: &str,
) {
    if new_name.is_empty() {
        win.set_status("Name cannot be empty.".into());
        return;
    }

    if password.is_empty() {
        if old_name != new_name
            && let Err(e) = app.keystore.rename_password(old_name, new_name)
        {
            win.set_status(format!("Rename error: {e:#}").into());
            return;
        }
    } else {
        let result = {
            let c = app.cached.lock().unwrap();
            match c.as_slice() {
                Some(mk) => app.keystore.store_password(
                    new_name,
                    password.as_bytes(),
                    mk,
                ),
                None => return,
            }
        };
        if let Err(e) = result {
            win.set_status(format!("Store error: {e:#}").into());
            return;
        }
        if old_name != new_name
            && let Err(e) = app.keystore.remove_password(old_name)
        {
            win.set_status(format!("Remove error: {e:#}").into());
            return;
        }
    }

    refresh(app, win);
    win.set_status(format!("Updated {new_name}.").into());
}

fn remove_password(app: &mut App, win: &ui::MainWindow, name: &str) {
    let result = if app.keystore.has_totp(name) {
        app.keystore.remove_totp(name)
    } else {
        app.keystore.remove_password(name)
    };
    match result {
        Ok(()) => {
            refresh(app, win);
            win.set_status(format!("Removed {name}.").into());
        }
        Err(e) => {
            win.set_status(format!("Remove error: {e:#}").into());
        }
    }
}

fn refresh(app: &mut App, win: &ui::MainWindow) {
    match list_entries(&app.keystore) {
        Ok(entries) => {
            app.entries = entries.clone();
            let model = slint::VecModel::from(entries);
            win.set_entries(slint::ModelRc::new(model));
            win.set_selected_index(0);
        }
        Err(e) => {
            win.set_status(format!("List error: {e:#}").into());
        }
    }
}

fn list_entries(keystore: &Keystore) -> anyhow::Result<Vec<ui::EntryInfo>> {
    let mut entries = Vec::new();
    for name in keystore.list_passwords()? {
        entries.push(ui::EntryInfo {
            name: name.into(),
            is_totp: false,
        });
    }
    for name in keystore.list_totps()? {
        entries.push(ui::EntryInfo {
            name: name.into(),
            is_totp: true,
        });
    }
    entries.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(entries)
}

struct App {
    keystore: Arc<Keystore>,
    clipboard: Arc<Mutex<Option<clipboard::ClipboardHandle>>>,
    cached: Arc<Mutex<CachedKey>>,
    entries: Vec<ui::EntryInfo>,
    clipboard_blocked: bool,
}

/// Convert days since Unix epoch (1970-01-01) to (year, month, day).
/// Uses the Howard Hinnant algorithm.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468; // shift epoch to 0000-03-01
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u32; // day of era [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365; // year of era [0, 399]
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // day of year [0, 365]
    let mp = (5 * doy + 2) / 153; // month [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // day [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y, m, d)
}

mod backup;
mod clipboard;
mod keystore;
mod memory_guard;
mod settings;
mod single_instance;
mod totp;
mod ui;
