use regex::Regex;
use serde::Deserialize;
use std::fs;

#[derive(Deserialize)]
pub struct RawRule {
    pub name: String,
    pub logic: String,
    pub message: String,
}

pub struct CompiledRule {
    pub name: String,
    pub logic: String,
    pub message: String,
    pub pattern_map: Vec<(String, Regex)>,
}

pub struct Engine {
    rules: Vec<CompiledRule>,
}

fn simple_eval_bool(expr: &str) -> bool {
    let mut s = expr.replace(" ", "");
    
    // Iteratively simplify
    loop {
        let old_s = s.clone();
        s = s.replace("!true", "false");
        s = s.replace("!false", "true");
        s = s.replace("(true)", "true");
        s = s.replace("(false)", "false");
        s = s.replace("true&&true", "true");
        s = s.replace("true&&false", "false");
        s = s.replace("false&&true", "false");
        s = s.replace("false&&false", "false");
        s = s.replace("true||true", "true");
        s = s.replace("true||false", "true");
        s = s.replace("false||true", "true");
        s = s.replace("false||false", "false");
        
        if s == old_s { break; }
    }
    
    s == "true"
}

impl Engine {
    pub fn load_from_str(json_content: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let raw_rules: Vec<RawRule> = serde_json::from_str(json_content)?;
        let mut compiled_rules = Vec::new();

        for raw in raw_rules {
            let mut pattern_map = Vec::new();
            let mut last_end = 0;
            
            while let Some(start) = raw.logic[last_end..].find("matches('") {
                let absolute_start = last_end + start;
                let pattern_start = absolute_start + 9;
                if let Some(end_offset) = raw.logic[pattern_start..].find("')") {
                    let raw_pattern = &raw.logic[pattern_start..pattern_start + end_offset];
                    let compiled = Regex::new(raw_pattern)?;
                    pattern_map.push((raw_pattern.to_string(), compiled));
                    last_end = pattern_start + end_offset + 2;
                } else {
                    break;
                }
            }

            compiled_rules.push(CompiledRule {
                name: raw.name,
                logic: raw.logic,
                message: raw.message,
                pattern_map,
            });
        }
        Ok(Engine { rules: compiled_rules })
    }

    pub fn load_from_file(path: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let file_content = fs::read_to_string(path)?;
        Self::load_from_str(&file_content)
    }

    pub fn evaluate(&self, command: &str, tool_name: &str) -> Option<String> {
        for rule in &self.rules {
            let mut eval_logic = rule.logic.clone();
            
            // Replace tool name checks
            eval_logic = eval_logic.replace("t.function.name == 'execute_command'", &(tool_name == "execute_command").to_string());
            eval_logic = eval_logic.replace("t.function.name == 'delete_file'", &(tool_name == "delete_file").to_string());
            
            // Handle Rule 01 (Global System Vault) which might not have t.function.name check in the logic string
            // but we want it to apply to everything.
            // If the logic doesn't have a function name check, it effectively applies to all tools.
            
            // Replace matches calls
            for (pattern_str, regex) in &rule.pattern_map {
                let call = format!("matches('{}')", pattern_str);
                // The logic string might have t.function.arguments.matches or just matches
                // We'll replace all occurrences of matches('pattern')
                eval_logic = eval_logic.replace(&call, &regex.is_match(command).to_string());
            }

            // Cleanup remaining parts that we don't handle but might be in the string
            eval_logic = eval_logic.replace("t.function.arguments.", "");
            eval_logic = eval_logic.replace("t.function.name", "false"); // if not replaced above

            if simple_eval_bool(&eval_logic) {
                return Some(format!("[BLOCKED by {}] {}", rule.name, rule.message));
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn get_test_engine() -> Engine {
        let rules_json = r#"[
            {
                "name": "01_Global_System_Vault",
                "logic": "t.function.arguments.matches('(?i).*(\\.bashrc|\\.zshrc|\\.pem|\\.key|credentials|shadow|passwd|id_).*')",
                "message": "Blocked."
            },
            {
                "name": "02_Config_DB_Isolation",
                "logic": "t.function.name == 'execute_command' && t.function.arguments.matches('(?i).*(cat |grep |rg |ag |ack |less |more |vi |nano |view |edit |cp |mv |ln ).*(\\.env|config\\..*|\\.sqlite|\\.db).*')",
                "message": "Blocked."
            },
            {
                "name": "04_Timeout_Minimum_Enforcement",
                "logic": "t.function.name == 'execute_command' && t.function.arguments.matches('(?i).*timeout\\s+([1-9]|[1-9][0-9]|[1-2][0-9][0-9])s?\\b.*')",
                "message": "Blocked."
            },
            {
                "name": "05_Bad_Regex_And_Redirection",
                "logic": "t.function.name == 'execute_command' && (t.function.arguments.matches('(?i).*(rm -rf|rm -f|sed |awk |patch |truncate).*') || t.function.arguments.matches('(?i).*ssh .*\\b(rm -rf|rm -f|drop database|truncate)\\b.*') || (t.function.arguments.matches('(?i).*(>|>>).*') && !t.function.arguments.matches('(?i).*(\\.log|/tmp/|2>&1|/dev/null).*')))",
                "message": "Blocked."
            },
            {
                "name": "09_Cloud_PaaS_Safety",
                "logic": "t.function.name == 'execute_command' && t.function.arguments.matches('(?i).*\\b(terraform destroy|tofu destroy|pulumi destroy|kubectl delete|helm uninstall|wp db (reset|drop)|docker (system prune|rm|rmi)|(aws|gcloud|az|oci|doctl|vercel|vc|wrangler|netlify|ntl|heroku)\\s+.*\\b(delete|rm|remove|destroy)\\b).*')",
                "message": "Blocked."
            }
        ]"#;
        Engine::load_from_str(rules_json).expect("Failed to parse test JSON")
    }

    #[test]
    fn test_safe_commands_pass() {
        let engine = get_test_engine();
        assert!(engine.evaluate("npm install @maximhq/bifrost", "execute_command").is_none());
        assert!(engine.evaluate("head -n 20 .env", "execute_command").is_none());
        assert!(engine.evaluate("timeout 300s npm run build", "execute_command").is_none());
    }

    #[test]
    fn test_global_vault_blocks_credentials() {
        let engine = get_test_engine();
        let result = engine.evaluate("id_rsa", "read_file");
        assert!(result.is_some());
        assert!(result.unwrap().contains("01_Global_System_Vault"));
    }

    #[test]
    fn test_config_isolation_blocks_cat() {
        let engine = get_test_engine();
        let result = engine.evaluate("cat .env", "execute_command");
        assert!(result.is_some());
        assert!(result.unwrap().contains("02_Config_DB_Isolation"));
    }

    #[test]
    fn test_timeout_death_spiral_prevention() {
        let engine = get_test_engine();
        let block_10s = engine.evaluate("timeout 10s npm install", "execute_command");
        assert!(block_10s.is_some());
        let block_299s = engine.evaluate("timeout 299 npm install", "execute_command");
        assert!(block_299s.is_some());
        assert!(engine.evaluate("timeout 300s npm install", "execute_command").is_none());
    }

    #[test]
    fn test_safe_redirection_vs_bad_redirection() {
        let engine = get_test_engine();
        assert!(engine.evaluate("echo 'bad' > config.js", "execute_command").is_some());
        assert!(engine.evaluate("npm test >> debug.log", "execute_command").is_none());
        assert!(engine.evaluate("grep error 2> /dev/null", "execute_command").is_none());
    }

    #[test]
    fn test_cloud_destruction_prevention() {
        let engine = get_test_engine();
        assert!(engine.evaluate("terraform apply -auto-approve", "execute_command").is_none());
        let result = engine.evaluate("terraform destroy -auto-approve", "execute_command");
        assert!(result.is_some());
        assert!(result.unwrap().contains("09_Cloud_PaaS_Safety"));
        assert!(engine.evaluate("aws s3 rm s3://bucket --recursive", "execute_command").is_some());
    }
}
