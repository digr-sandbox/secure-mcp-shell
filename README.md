# Secure MCP Shell Interceptor

A zero-trust, linear-time regex sandbox designed to sit between AI agents and the local shell environment. 

## 1. Why This Project Exists (The Problem Space)
When deploying highly autonomous agents to manage infrastructure and write code, you are giving an LLM direct access to a local terminal. This creates three critical failure points that standard toolsets fail to address:

**The Hallucination Threat:** Agents can accidentally wipe unbacked-up client databases, delete worktrees, or execute `terraform destroy` due to a misunderstood prompt or a bad regex patch. Relying solely on a system prompt (like `.claudecode.md`) is insufficient, as LLMs frequently ignore instructions when they get tunnel vision during debugging.

**The "Death Spiral":** If you simply revoke a tool or return a generic exit code 1 when an agent tries a prohibited action, the LLM assumes a technical failure. It will spend your entire token budget trying to debug the block—reinstalling packages, checking permissions, and looping endlessly.

**The Performance Bottleneck:** Implementing complex regex filters in Node.js or Python introduces the risk of ReDoS (Regular Expression Denial of Service) due to backtracking engines, which can spike CPU usage and crash local containers.

**The Solution:** This Rust binary exists to provide a zero-latency, mathematically safe sandbox. It physically intercepts the Model Context Protocol (MCP) JSON-RPC requests before they reach the shell. By returning explicit, semantic `isError: true` messages (e.g., "Security Policy: sed is blocked"), it actively guides the agent's reasoning engine, stopping the death spiral while protecting the system.

## 2. How it Works with Bifrost
Bifrost acts as the orchestration layer (the MCP Client). It is responsible for token compression, routing, and maintaining the session with the LLM.

Instead of Bifrost talking directly to your bash environment via a generic wrapper like `@modelcontextprotocol/server-shell`, it talks to your compiled Rust binary.

**The Execution Flow:**
1.  **Handshake:** Bifrost starts the Rust binary over STDIO. The Rust app parses your `rules.json` instantly into memory and advertises the `execute_command` tool back to Bifrost.
2.  **Tool Call:** The LLM decides to run `cat .env`. Bifrost formats this into a standard MCP JSON-RPC request and pipes it to the Rust binary's standard input.
3.  **Evaluation (Microseconds):** The Rust Thompson NFA engine evaluates the string against your rules.
4.  **The Pivot:** Because `cat .env` violates Rule 02, Rust intercepts it. It immediately prints a JSON response back to Bifrost's standard output with the custom block message.
5.  **The OS Layer:** If the command had been safe (e.g., `npm install`), Rust would have spawned a child process, executed it in `/bin/bash`, captured the stdout/stderr, and packaged it back to Bifrost.

## 3. How to Configure it in Bifrost
Because the Rust app fully adheres to the Model Context Protocol, Bifrost treats it like any other server. Instead of using `@modelcontextprotocol/server-shell` or `mcp-shell`, configure your agent to point directly to the compiled binary.

Navigate to **MCP Gateway > Add MCP Server** (or edit your existing shell server) and use these exact parameters:
- **Name:** `secure-localshell`
- **Connection Type:** `STDIO`
- **Command:** `/home/eaxelrod/GitHub/secure-mcp-shell/target/release/secure-mcp-shell` (Absolute path to your compiled binary)
- **Arguments:** (Leave completely empty)
- **Code Mode Server:** Toggle ON.

**Why:** Even though the security filtering is handled by Rust, keeping Code Mode active allows Bifrost to bundle this shell's schemas with your other tools, preserving your 90% token reduction.

## 4. Deployment Constraints & Compatibility
This Rust interceptor is not a universal drop-in plugin for all AI tools. It provides mathematically guaranteed "Zero-Trust" security only in environments where it can act as an unavoidable bottleneck.

### ✅ Where to Use This (Wrappers & Dedicated Agents)
This project is designed specifically for containerized, wrapped, or highly controlled headless environments where you dictate the tool schema:
- **Orchestration Wrappers (Bifrost):** In a Bifrost environment, the gateway sits completely between the LLM and the local machine. By replacing the default localshell with this Rust binary, all OS-level intent is forced through the regex engine before it ever touches a shell environment. There is no backdoor.
- **Dedicated Headless Agents (OpenClaw, ZeroClaw, PicoClaw):** When building or configuring these dedicated CLI agents, you have absolute control over their tool payload. By providing this Rust MCP as their only shell tool, they are physically constrained by your governance rules.

### 🛑 Where NOT to Use This (Agentic IDEs & Native Clients)
Do not install this as an MCP server directly into desktop IDEs, CLI clients, or general-purpose agent workflows, such as Cursor, Claude Code, Zed, Roo Code, etc.

**The "Native Bypass" Problem:** These applications ship with hardcoded, native terminal execution tools (e.g., `run_terminal_command`). If you attach `secure-mcp-shell` to these clients, the LLM simply has two ways to run a command. If the Rust sandbox blocks an attempt, the LLM will bypass the MCP and use the native, unrestricted terminal tool instead. This binary is a firewall that requires a host environment that does not offer the agent an alternative route to the underlying OS.

## 5. Prerequisites
Before building, ensure you have the following installed:
- **Rust Toolchain:** `cargo` and `rustc` are required. You can install them via [rustup.rs](https://rustup.rs/).

## 6. Build & Testing Instructions
Navigate to the project directory and build the release binary:
```bash
cd secure-mcp-shell
cargo build --release
```

### Running Tests
To validate the `rules.json` logic without an LLM, run the built-in test harness:
```bash
cargo test
```

## 7. Configuration
Security boundaries are defined in `rules.json` using Bifrost's CEL schema. The Rust engine parses the `matches('...')` strings and compiles them into a highly optimized Thompson NFA, eliminating the risk of ReDoS (Regular Expression Denial of Service).

**Example `rules.json` format:**
```json
[
  {
    "name": "01_Global_System_Vault",
    "logic": "t.function.arguments.matches('(?i).*(\\.bashrc|\\.zshrc|\\.pem).*')",
    "message": "Security Policy: Access to root system files is strictly prohibited."
  }
]
```
