use anyhow::Result;
use clap::{Parser, Subcommand};
use lddtree::DependencyAnalyzer;
use libc::{c_char, c_int, c_void, off_t, size_t};
use libc::{pid_t, uid_t};
use std::fs;
use yaui::{PtraceScope, SELinuxEnforcement};

#[derive(Parser)]
#[command(version, about, long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Gets health status of the current system relating to its ability to ptrace external processes
    Health,
    /// Checks if a process can be injected into
    Check {
        /// Identifier to target application to check
        target: pid_t,
    },
}

fn command_health() -> Result<()> {
    let user_euid: uid_t = unsafe { libc::geteuid() };
    match user_euid {
        0 => tracing::info!("running as root"),
        _ => tracing::warn!("running as non-root user (euid={user_euid})"),
    }

    // Check Yama ptrace scope.
    match yaui::get_ptrace_scope() {
        Ok(Some(scope)) => {
            tracing::debug!("ptrace scope: {scope}");
            match scope {
                PtraceScope::Classic => tracing::info!(
                    "ptrace scope is classic, no restrictions on ptrace permissions."
                ),
                PtraceScope::Restricted => {
                    tracing::warn!(
                        "ptrace scope is restricted, only parent processes can ptrace their children."
                    );
                }
                PtraceScope::AdminOnly => {
                    tracing::warn!(
                        "ptrace scope is admin-only, only processes with CAP_SYS_PTRACE can use ptrace."
                    );
                }
                PtraceScope::NoAttach => {
                    tracing::error!("ptrace scope is no-attach, no processes can use ptrace.")
                }
            }
        }
        Ok(None) => tracing::info!("ptrace scope specification through Yama LSM not present."),
        Err(e) => tracing::error!("failed to get ptrace scope: {}", e),
    }

    // Check SELinux enforcement.
    match yaui::get_selinux_enforcement() {
        Ok(Some(enforce)) => {
            tracing::debug!("selinux enforcement: {enforce}");
            match enforce {
                SELinuxEnforcement::Permissive => tracing::info!(
                    "selinux is being permissive, selinux is enabled but not enforcing policies."
                ),
                SELinuxEnforcement::Enforcing => {
                    tracing::warn!("selinux is being enforcing, considering setting to permissive.")
                }
            }
        }
        Ok(None) => tracing::info!("selinux enforcement information not present."),
        Err(e) => tracing::error!("failed to get selinux enforcement: {}", e),
    }

    Ok(())
}

fn command_check(pid: pid_t) -> Result<()> {
    // find backing executable of the target process.
    let Ok(exe_link) = fs::read_link(format!("/proc/{pid}/exe")) else {
        tracing::error!("failed to read target process executable link.");
        return Ok(());
    };
    tracing::info!("target process executable: {exe_link:?}");

    // read the dynamic library tree of the target process executable.
    let Ok(dep_tree) = DependencyAnalyzer::default().analyze(exe_link) else {
        tracing::error!("failed to read target process dynamic link library tree.");
        return Ok(());
    };
    tracing::info!("target process dynamic link library tree successfully read.");

    // interpreter should be our libdl, but we can always check if libdl is defined in the libraries also.
    match dep_tree.interpreter {
        Some(interpreter) => tracing::info!("target process interpreter: {interpreter:?}"),
        None => {
            tracing::warn!("{dep_tree:?}");
            tracing::warn!(
                "target process does not have an interpreter, cannot be ptraced or injected into."
            );
            return Ok(());
        }
    };

    dep_tree.libraries.iter().for_each(|(lib_name, _lib)| {
        tracing::debug!("target process library: {lib_name:?}");
    });

    // check for libdl
    let libdl = dep_tree
        .libraries
        .iter()
        .find(|(lib_name, _lib)| lib_name.starts_with("libdl.so"));
    if let Some((lib_name, lib)) = libdl {
        tracing::info!(
            "target process has libdl library: {lib_name:?} with full path {:?}",
            lib.path
        );
    } else {
        tracing::warn!(
            "target process does not have a libdl library, cannot be ptraced or injected into."
        );
    }

    // check for libc
    let libc = dep_tree
        .libraries
        .iter()
        .find(|(lib_name, _lib)| lib_name.starts_with("libc.so"));
    if let Some((lib_name, lib)) = libc {
        tracing::info!(
            "target process has libc library: {lib_name:?} with full path {:?}",
            lib.path
        );

        if let Ok(libc_lib) = unsafe { libloading::Library::new(&lib.path) } {
            tracing::debug!("libc library loaded successfully for symbol resolution.");

            // check for mmap
            if let Ok(_) = unsafe {
                libc_lib.get::<unsafe extern "C" fn(
                    *const c_void,
                    size_t,
                    c_int,
                    c_int,
                    c_int,
                    off_t,
                ) -> *mut c_void>(b"mmap")
            } {
                tracing::info!("libc provides a mmap symbol.");
            } else {
                tracing::warn!("libc does not provide a mmap symbol.");
            }

            // check for munmap
            if let Ok(_) = unsafe {
                libc_lib.get::<unsafe extern "C" fn(*const c_void, size_t) -> c_int>(b"munmap")
            } {
                tracing::info!("libc provides a munmap symbol.");
            } else {
                tracing::warn!("libc does not provide a munmap symbol.");
            }

            // check for dlopen
            if let Ok(_) = unsafe {
                libc_lib
                    .get::<unsafe extern "C" fn(*const c_char, c_int) -> *const c_void>(b"dlopen")
            } {
                tracing::info!("libc provides a dlopen symbol.");
            } else {
                tracing::warn!("libc does not provide a dlopen symbol.");
            }

            // check for dlerror
            if let Ok(_) =
                unsafe { libc_lib.get::<unsafe extern "C" fn() -> *const c_char>(b"dlerror") }
            {
                tracing::info!("libc provides a dlerror symbol.");
            } else {
                tracing::warn!("libc does not provide a dlerror symbol.");
            }

            // check for dlclose
            if let Ok(_) =
                unsafe { libc_lib.get::<unsafe extern "C" fn(*const c_void) -> c_int>(b"dlclose") }
            {
                tracing::info!("libc provides a dlclose symbol.");
            } else {
                tracing::warn!("libc does not provide a dlclose symbol.");
            }
        } else {
            tracing::error!("failed to load libc library for symbol resolution.");
        }
    } else {
        tracing::warn!(
            "target process does not have a libc library, cannot be ptraced or injected into."
        );
    }

    Ok(())
}

fn main() -> Result<()> {
    tracing_subscriber::fmt().without_time().compact().init();

    let args = Cli::parse();

    match args.command {
        Commands::Health => command_health()?,
        Commands::Check { target } => {
            command_check(target)?;
        }
    }

    Ok(())
}
