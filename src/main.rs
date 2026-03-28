mod engine;
mod executor;

use engine::Engine;
use serde_json::{json, Value};
use tokio::io::{self, AsyncBufReadExt, AsyncWriteExt, BufReader};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // 1. Initialize the Zero-Trust Engine
    let rules_path = std::env::var("RULES_JSON_PATH")
        .unwrap_or_else(|_| "/home/eaxelrod/GitHub/secure-mcp-shell/rules.json".to_string());

    let engine = Engine::load_from_file(&rules_path)
        .expect("Failed to load rules.json");

    let stdin = io::stdin();
    let mut stdout = io::stdout();
    let mut reader = BufReader::new(stdin).lines();

    // 2. The MCP Event Loop
    while let Ok(Some(line)) = reader.next_line().await {
        let req: Value = match serde_json::from_str(&line) {
            Ok(v) => v,
            Err(_) => continue,
        };

        let id = req["id"].clone();
        let method = req["method"].as_str().unwrap_or("");

        let response = match method {
            "initialize" => {
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "protocolVersion": "2024-11-05",
                        "capabilities": { "tools": {} },
                        "serverInfo": { "name": "secure-mcp-shell", "version": "1.0.0" }
                    }
                })
            }
            "ping" => {
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {}
                })
            }
            "tools/list" => {
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "tools": [{
                            "name": "execute_command",
                            "description": "Run a shell command on the local system. Security guardrails are active.",
                            "inputSchema": {
                                "type": "object",
                                "properties": { "command": { "type": "string" } },
                                "required": ["command"]
                            }
                        }]
                    }
                })
            }
            "tools/call" => {
                let tool_name = req["params"]["name"].as_str().unwrap_or("");
                let cmd = req["params"]["arguments"]["command"].as_str().unwrap_or("");
                
                if let Some(error_msg) = engine.evaluate(cmd, tool_name) {
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "content": [{ "type": "text", "text": error_msg }],
                            "isError": true 
                        }
                    })
                } else {
                    match executor::run_command(cmd).await {
                        Ok((output, is_error)) => {
                            json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": {
                                    "content": [{ "type": "text", "text": output }],
                                    "isError": is_error
                                }
                            })
                        }
                        Err(err_msg) => {
                            json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": {
                                    "content": [{ "type": "text", "text": err_msg }],
                                    "isError": true
                                }
                            })
                        }
                    }
                }
            }
            _ => continue,
        };

        let mut out = serde_json::to_string(&response)?;
        out.push('\n');
        stdout.write_all(out.as_bytes()).await?;
        stdout.flush().await?;
    }

    Ok(())
}
