//! Output of command line commands in a Windows GUI program.
//!
//! Release builds use the Windows "GUI" subsystem, so they start without a console and
//! everything they print is lost, even when started from a terminal.

/// Connection to the terminal that started this program. Dropping it disconnects again.
///
/// Does nothing on other systems and in programs that already have a console.
#[derive(Debug)]
#[must_use = "the terminal is disconnected again when this value is dropped"]
pub struct ParentConsole {
    #[cfg(windows)]
    attached: Option<windows::Attached>,
}

impl ParentConsole {
    /// Connects standard input, output and error to the terminal of the parent process.
    /// Streams that are redirected to a file or a pipe stay redirected.
    pub fn attach() -> Self {
        Self {
            #[cfg(windows)]
            attached: windows::Attached::new(),
        }
    }
}

impl Drop for ParentConsole {
    fn drop(&mut self) {
        #[cfg(windows)]
        drop(self.attached.take());
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod windows {
    use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Console::{
        ATTACH_PARENT_PROCESS, AttachConsole, FreeConsole, GetStdHandle, STD_ERROR_HANDLE,
        STD_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, SetStdHandle,
    };

    const STREAMS: [STD_HANDLE; 3] = [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE];

    /// Standard handles as they were before attaching.
    #[derive(Debug)]
    pub(super) struct Attached([HANDLE; 3]);

    impl Attached {
        pub(super) fn new() -> Option<Self> {
            // SAFETY: These calls only read or replace the standard handles of this process.
            unsafe {
                let before = STREAMS.map(|stream| GetStdHandle(stream));
                if AttachConsole(ATTACH_PARENT_PROCESS) == 0 {
                    return None;
                }
                // Attaching can replace streams that the shell redirected.
                for (stream, handle) in STREAMS.into_iter().zip(before) {
                    if !handle.is_null() && handle != INVALID_HANDLE_VALUE {
                        SetStdHandle(stream, handle);
                    }
                }
                Some(Self(before))
            }
        }
    }

    impl Drop for Attached {
        fn drop(&mut self) {
            // SAFETY: As above. The console handles become invalid with `FreeConsole`, so they
            // are replaced before a later handle with the same number could receive output.
            unsafe {
                for (stream, handle) in STREAMS.into_iter().zip(self.0) {
                    SetStdHandle(stream, handle);
                }
                FreeConsole();
            }
        }
    }
}
