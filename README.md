# Secure MCP Shell Interceptor

A zero-trust, linear-time regex sandbox designed to sit between AI agents and the local shell environment. 

## Build Instructions
Navigate to the project directory and build the release binary:
```bash
cd secure-mcp-shell
cargo build --release
```

## Configuration
Security boundaries are defined in `rules.json` using Bifrost's CEL schema. The Rust engine parses the `matches('...')` strings and compiles them into a highly optimized Thompson NFA, eliminating the risk of ReDoS (Regular Expression Denial of Service).

## Integrating with Bifrost / Agent Frameworks
Instead of using `@modelcontextprotocol/server-shell` or `mcp-shell`, configure your agent to point directly to the compiled binary.

### Bifrost Configuration:
- **Connection Type:** STDIO
- **Command:** `/home/eaxelrod/GitHub/frontend-templates/secure-mcp-shell/target/release/secure-mcp-shell`
- **Arguments:** `[]`
- **Code Mode:** ON
