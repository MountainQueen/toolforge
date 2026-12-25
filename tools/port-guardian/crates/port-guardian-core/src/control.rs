use std::process::Command;

/// Safely terminates a user process by PID, refusing critical OS PIDs (0..=4) and the current process.
pub fn terminate_process(pid: u32) -> Result<String, String> {
    if pid <= 4 {
        return Err(format!("Refusing to terminate protected system PID {pid}."));
    }
    if pid == std::process::id() {
        return Err("Refusing to terminate PortGuardian's own process.".into());
    }

    #[cfg(target_os = "windows")]
    {
        let out = Command::new("taskkill")
            .args(["/PID", &pid.to_string(), "/F"])
            .output()
            .map_err(|e| format!("Failed invoking taskkill: {e}"))?;
        if out.status.success() {
            Ok(format!("Terminated PID {pid}."))
        } else {
            Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
        }
    }

    #[cfg(not(target_os = "windows"))]
    {
        let out = Command::new("kill")
            .args(["-TERM", &pid.to_string()])
            .output()
            .map_err(|e| format!("Failed invoking kill: {e}"))?;
        if out.status.success() {
            Ok(format!("Sent SIGTERM to PID {pid}."))
        } else {
            Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
        }
    }
}
