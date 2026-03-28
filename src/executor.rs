use std::process::Stdio;
use tokio::process::Command;

pub async fn run_command(cmd: &str) -> Result<(String, bool), String> {
    match Command::new("bash")
        .arg("-c")
        .arg(cmd)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
    {
        Ok(output) => {
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            
            let mut combined = stdout.to_string();
            if !stderr.is_empty() {
                combined.push_str(&format!("\nErrors:\n{}", stderr));
            }
            
            Ok((combined, !output.status.success()))
        }
        Err(e) => Err(format!("Execution failed: {}", e)),
    }
}
