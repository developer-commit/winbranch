use crate::{CTRL_C_COUNT, CliRenderContext, output::string_at};
use anyhow::Result;
use chrono::Utc;
use serde_json::{Value, json};
use std::{
    io::IsTerminal,
    sync::{
        atomic::Ordering,
        mpsc::{self, RecvTimeoutError, Sender},
    },
    thread::JoinHandle,
};
use winbranch_application::{
    Application, ExecutionObserver, OperationStarted, ReadSemantics, TargetSelection,
};
use windows_sys::Win32::System::Console::{CTRL_BREAK_EVENT, CTRL_C_EVENT, SetConsoleCtrlHandler};

pub(crate) struct CliExecutionObserver<'a> {
    application: Application,
    render_context: &'a mut CliRenderContext,
    ctrl_handler_installed: bool,
    ctrl_c_relay: Option<CtrlCCancelRelay>,
    progress_relay: Option<OperationProgressRelay>,
}

impl<'a> CliExecutionObserver<'a> {
    pub(crate) fn new(application: Application, render_context: &'a mut CliRenderContext) -> Self {
        Self {
            application,
            render_context,
            ctrl_handler_installed: false,
            ctrl_c_relay: None,
            progress_relay: None,
        }
    }

    fn stop_command_relays(&mut self) -> Result<()> {
        if let Some(relay) = &mut self.ctrl_c_relay {
            relay.stop();
        }
        self.ctrl_c_relay = None;
        if self.ctrl_handler_installed {
            set_console_ctrl_handler(false)?;
            self.ctrl_handler_installed = false;
        }
        Ok(())
    }

    fn stop_progress_relay(&mut self) {
        if let Some(relay) = &mut self.progress_relay {
            relay.stop();
        }
        self.progress_relay = None;
    }
}

impl ExecutionObserver for CliExecutionObserver<'_> {
    fn execution_context(
        &mut self,
        target: &TargetSelection,
        read_semantics: ReadSemantics,
    ) -> Result<()> {
        self.render_context.target = Some(target.clone());
        self.render_context.read_semantics = read_semantics.as_str();
        Ok(())
    }

    fn operation_started(&mut self, event: &OperationStarted) -> Result<()> {
        let operation_id = event.handle.operation_id.clone();
        self.render_context.operation_id = Some(operation_id.clone());

        if event.handle.cancellable {
            CTRL_C_COUNT.store(0, Ordering::SeqCst);
            set_console_ctrl_handler(true)?;
            self.ctrl_handler_installed = true;
            if !self.render_context.json {
                eprintln!(
                    "Operation: {operation_id} (Ctrl+C once requests checkpoint cancellation; twice leaves recovery evidence)"
                );
            }
            self.ctrl_c_relay = Some(CtrlCCancelRelay::spawn(
                self.application.clone(),
                operation_id.clone(),
            )?);
        }

        let progress_mode = if self.render_context.jsonl_events {
            Some(ProgressOutputMode::Jsonl)
        } else if !self.render_context.json && std::io::stderr().is_terminal() {
            Some(ProgressOutputMode::Human)
        } else {
            None
        };
        self.progress_relay = progress_mode
            .map(|mode| OperationProgressRelay::spawn(self.application.clone(), operation_id, mode))
            .transpose()?;
        Ok(())
    }

    fn command_finished(&mut self) -> Result<()> {
        self.stop_command_relays()
    }

    fn operation_finished(&mut self) -> Result<()> {
        self.stop_progress_relay();
        Ok(())
    }
}

impl Drop for CliExecutionObserver<'_> {
    fn drop(&mut self) {
        let _ = self.stop_command_relays();
        self.stop_progress_relay();
    }
}

pub(crate) struct CtrlCCancelRelay {
    stop: Sender<()>,
    worker: Option<JoinHandle<()>>,
}

#[derive(Debug, Clone, Copy)]
enum ProgressOutputMode {
    Human,
    Jsonl,
}

struct OperationProgressRelay {
    stop: Sender<()>,
    worker: Option<JoinHandle<()>>,
}

impl OperationProgressRelay {
    fn spawn(
        application: Application,
        operation_id: String,
        mode: ProgressOutputMode,
    ) -> Result<Self> {
        let (stop, receiver) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            let mut checkpoint = String::new();
            let mut event_sequence = 0_u32;
            let mut emit = || -> bool {
                let Ok(operation) = application.operation_snapshot(&operation_id) else {
                    return false;
                };
                if operation.checkpoint != checkpoint {
                    checkpoint = operation.checkpoint.clone();
                    emit_progress(
                        mode,
                        &operation_id,
                        "checkpoint",
                        &checkpoint,
                        &operation.status.to_string(),
                        operation.stage.clone(),
                        Value::Null,
                    );
                }
                if let Ok(events) = application.operation_events(&operation_id, event_sequence, 256)
                {
                    for event in events {
                        event_sequence = event.sequence;
                        emit_progress(
                            mode,
                            &operation_id,
                            "journal",
                            &event.checkpoint,
                            &operation.status.to_string(),
                            event.stage,
                            event.payload,
                        );
                    }
                }
                operation.status.is_terminal()
            };
            loop {
                if emit() {
                    return;
                }
                match receiver.recv_timeout(std::time::Duration::from_millis(200)) {
                    Ok(()) | Err(RecvTimeoutError::Disconnected) => {
                        let _ = emit();
                        return;
                    }
                    Err(RecvTimeoutError::Timeout) => {}
                }
            }
        });
        Ok(Self {
            stop,
            worker: Some(worker),
        })
    }

    pub(crate) fn stop(&mut self) {
        let _ = self.stop.send(());
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn emit_progress(
    mode: ProgressOutputMode,
    operation_id: &str,
    source: &str,
    checkpoint: &str,
    status: &str,
    stage: Value,
    payload: Value,
) {
    match mode {
        ProgressOutputMode::Human => eprintln!(
            "Progress: {} — {}",
            string_at(stage.get("name"), checkpoint),
            string_at(stage.get("expected_next"), status)
        ),
        ProgressOutputMode::Jsonl => eprintln!(
            "{}",
            serde_json::to_string(&json!({
                "schema_version":1,
                "kind":"winbranch_progress",
                "operation_id":operation_id,
                "source":source,
                "checkpoint":checkpoint,
                "status":status,
                "stage":stage,
                "payload":payload,
                "emitted_at":Utc::now(),
            }))
            .expect("progress event must serialize")
        ),
    }
}

impl CtrlCCancelRelay {
    pub(crate) fn spawn(application: Application, operation_id: String) -> Result<Self> {
        let (stop, receiver) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            loop {
                match receiver.recv_timeout(std::time::Duration::from_millis(200)) {
                    Ok(()) | Err(RecvTimeoutError::Disconnected) => return,
                    Err(RecvTimeoutError::Timeout) => {
                        if CTRL_C_COUNT.load(Ordering::SeqCst) == 0 {
                            continue;
                        }
                        if application.request_operation_cancel(&operation_id).is_ok() {
                            return;
                        }
                        if match application.operation_snapshot(&operation_id) {
                            Ok(operation) => !operation.status.is_active(),
                            Err(_) => true,
                        } {
                            return;
                        }
                    }
                }
            }
        });
        Ok(Self {
            stop,
            worker: Some(worker),
        })
    }

    pub(crate) fn stop(&mut self) {
        let _ = self.stop.send(());
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

#[cfg(windows)]
pub(crate) unsafe extern "system" fn console_ctrl_handler(control_type: u32) -> i32 {
    if !matches!(control_type, CTRL_C_EVENT | CTRL_BREAK_EVENT) {
        return 0;
    }
    let count = CTRL_C_COUNT.fetch_add(1, Ordering::SeqCst) + 1;
    if count == 1 { 1 } else { 0 }
}

#[cfg(windows)]
fn set_console_ctrl_handler(enabled: bool) -> Result<()> {
    // SAFETY: the handler only mutates one lock-free atomic and remains a
    // static function for the process lifetime.
    let succeeded =
        unsafe { SetConsoleCtrlHandler(Some(console_ctrl_handler), i32::from(enabled)) };
    if succeeded == 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}

#[cfg(not(windows))]
fn set_console_ctrl_handler(_enabled: bool) -> Result<()> {
    Ok(())
}
