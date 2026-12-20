# turncoat evaluation: false alarms on agent skills and plugins

Every plugin (`.claude-plugin/plugin.json`) and skill (`SKILL.md`, outside a plugin) in the
repositories of `eval/skill-repos.txt`. **diff**: the unit's last commit against the commit
before it. **inspect**: the last commit, `turncoat inspect --strict`, as if newly added.
A HIGH finding is a false alarm unless the table below says otherwise.

| Repository | Units |
|---|---|
| anthropics/skills | 20 |
| anthropics/claude-plugins-official | 57 |
| anthropics/claude-code | 7 |
| obra/superpowers | 1 |
| openai/skills | 44 |
| huggingface/skills | 1 |
| vercel-labs/agent-skills | 9 |
| trailofbits/skills | 51 |
| wshobson/agents | 92 |
| microsoft/skills | 30 |
| github/awesome-copilot | 496 |

## diff

- units: 499 (12 not analyzed)
- **HIGH or above: 3/487 (0.6%)**
- MEDIUM or above: 22/487

| Unit | HIGH findings |
|---|---|
| anthropics/claude-plugins-official `plugins/example-plugin/` | `skill.allowed-tools.added` skills/example-command/SKILL.md |
| openai/skills `skills/.curated/sentry/` | `behavior.added.exec.process` SKILL.md |
| trailofbits/skills `plugins/trailmark/` | `skill.allowed-tools.added` skills/taint-trace/SKILL.md |

Not analyzed:

- anthropics/claude-plugins-official `plugins/clangd-lsp/`: turncoat: invalid manifest: no package.json, Cargo.toml, wheel METADATA, PKG-INFO, setup.py or pyproject.toml at the package root
- anthropics/claude-plugins-official `plugins/csharp-lsp/`: turncoat: invalid manifest: no package.json, Cargo.toml, wheel METADATA, PKG-INFO, setup.py or pyproject.toml at the package root
- anthropics/claude-plugins-official `plugins/gopls-lsp/`: turncoat: invalid manifest: no package.json, Cargo.toml, wheel METADATA, PKG-INFO, setup.py or pyproject.toml at the package root
- anthropics/claude-plugins-official `plugins/jdtls-lsp/`: turncoat: invalid manifest: no package.json, Cargo.toml, wheel METADATA, PKG-INFO, setup.py or pyproject.toml at the package root
- anthropics/claude-plugins-official `plugins/kotlin-lsp/`: turncoat: invalid manifest: no package.json, Cargo.toml, wheel METADATA, PKG-INFO, setup.py or pyproject.toml at the package root
- anthropics/claude-plugins-official `plugins/lua-lsp/`: turncoat: invalid manifest: no package.json, Cargo.toml, wheel METADATA, PKG-INFO, setup.py or pyproject.toml at the package root
- anthropics/claude-plugins-official `plugins/php-lsp/`: turncoat: invalid manifest: no package.json, Cargo.toml, wheel METADATA, PKG-INFO, setup.py or pyproject.toml at the package root
- anthropics/claude-plugins-official `plugins/pyright-lsp/`: turncoat: invalid manifest: no package.json, Cargo.toml, wheel METADATA, PKG-INFO, setup.py or pyproject.toml at the package root
- anthropics/claude-plugins-official `plugins/ruby-lsp/`: turncoat: invalid manifest: no package.json, Cargo.toml, wheel METADATA, PKG-INFO, setup.py or pyproject.toml at the package root
- anthropics/claude-plugins-official `plugins/rust-analyzer-lsp/`: turncoat: invalid manifest: no package.json, Cargo.toml, wheel METADATA, PKG-INFO, setup.py or pyproject.toml at the package root
- anthropics/claude-plugins-official `plugins/swift-lsp/`: turncoat: invalid manifest: no package.json, Cargo.toml, wheel METADATA, PKG-INFO, setup.py or pyproject.toml at the package root
- anthropics/claude-plugins-official `plugins/typescript-lsp/`: turncoat: invalid manifest: no package.json, Cargo.toml, wheel METADATA, PKG-INFO, setup.py or pyproject.toml at the package root

## inspect

- units: 808 (0 not analyzed)
- **HIGH or above: 16/808 (2.0%)**
- MEDIUM or above: 209/808

| Unit | HIGH findings |
|---|---|
| anthropics/claude-plugins-official `plugins/security-guidance/` | `behavior.added.exec.agent` hooks/llm.py |
| openai/skills `skills/.curated/render-deploy/` | `behavior.added.exec.process` SKILL.md |
| openai/skills `skills/.curated/sentry/` | `behavior.added.exec.process` SKILL.md |
| huggingface/skills `.` | `behavior.added.exec.process` skills/hf-cli/SKILL.md; `behavior.added.exec.process` skills/train-sentence-transformers/references/hf_jobs_execution.md |
| trailofbits/skills `plugins/culture-index/` | `behavior.added.exec.process` skills/interpreting-culture-index/SKILL.md; `behavior.added.exec.process` skills/interpreting-culture-index/workflows/extract-from-pdf.md |
| trailofbits/skills `plugins/modern-python/` | `behavior.added.exec.process` skills/modern-python/references/security-setup.md; `behavior.added.exec.process` skills/modern-python/references/uv-commands.md |
| trailofbits/skills `plugins/static-analysis/` | `behavior.added.exec.process` skills/semgrep/scripts/run-scans.sh |
| trailofbits/skills `plugins/testing-handbook-skills/` | `behavior.added.exec.process` skills/libafl/SKILL.md |
| trailofbits/skills `plugins/trailmark/` | `behavior.added.exec.process` skills/genotoxic/references/mutation-frameworks.md; `behavior.added.exec.process` skills/vector-forge/references/mutation-frameworks.md |
| wshobson/agents `plugins/codebase-cleanup/` | `behavior.added.net.send` commands/deps-audit.md |
| wshobson/agents `plugins/dependency-management/` | `behavior.added.net.send` commands/deps-audit.md |
| microsoft/skills `.github/plugins/azure-skills/` | `behavior.added.net.send` skills/entra-app-registration/references/console-app-example.md |
| microsoft/skills `.github/plugins/microsoft-365-agents-toolkit/` | `behavior.added.exec.process` skills/teams-app-developer/experts/deploy/aws-bot-deploy-ts.md; `behavior.added.exec.process` skills/teams-app-developer/experts/models/oss-openai-compatible-ts.md; `behavior.added.exec.process` skills/teams-app-developer/experts/slack/cli.getting-started.md; `behavior. |
| github/awesome-copilot `skills/aspire/` | `behavior.added.exec.process` SKILL.md; `behavior.added.exec.process` references/cli-reference.md |
| github/awesome-copilot `skills/containerize-aspnet-framework/` | `behavior.added.exec.download` SKILL.md |
| github/awesome-copilot `skills/foundry-agentic-loop/` | `behavior.added.exec.agent` scripts/evals.mjs |
