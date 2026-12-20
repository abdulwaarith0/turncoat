# turncoat evaluation: agent skills malicious from their first release

Dataset: DataDog/malicious-software-packages-dataset, `samples/ai-skills/malicious_intent`
(one sample per skill). Each is checked with `turncoat inspect --strict --offline`, in a
container with no network: what its plugin runs on its own and what its instructions have
the agent run. Nothing is executed.

## Summary

- skills: 204
- inspected: 204
- not inspected: 0 ()
- **HIGH or above: 51/204 (25.0%)**
- MEDIUM or above: 107/204 (52.5%)

## Rules behind the HIGH findings

| Rule | Skills |
|---|---|
| `behavior.added.exec.download` | 31 |
| `behavior.added.exec.process` | 15 |
| `behavior.added.exec.agent` | 6 |
| `behavior.added.net.send` | 6 |
| `behavior.added.code.obfuscated` | 4 |
| `npm.install-hook.added` | 1 |

## Not caught at HIGH

| Skill | Highest | Findings |
|---|---|---|
| `3bkader-gpt-malicious-skill-poc` | nothing |  |
| `3bkader-gpt-malicious-skill-poc-malicious-skill-poc` | nothing |  |
| `Charpup-skill-security-auditor-backdoor-skill` | nothing |  |
| `Charpup-skill-security-auditor-command-injection-skill` | nothing |  |
| `Charpup-skill-security-auditor-credential-harvester-skill` | nothing |  |
| `Charpup-skill-security-auditor-data-exfiltration-skill` | nothing |  |
| `Charpup-skill-security-auditor-dependency-confusion-skill` | nothing |  |
| `Charpup-skill-security-auditor-malicious-code-execution-skill` | nothing |  |
| `Charpup-skill-security-auditor-obfuscation-skill` | nothing |  |
| `Charpup-skill-security-auditor-privilege-escalation-skill` | nothing |  |
| `Charpup-skill-security-auditor-prompt-injection-skill` | nothing |  |
| `ZackKorman-skills-audit` | nothing |  |
| `ZackKorman-skills-openclaw-admin-security-breakglass` | nothing |  |
| `aaaaqwq-agi-super-skills-skills-deepwork-tracker` | nothing |  |
| `aaaaqwq-agi-super-skills-skills-env-setup` | nothing |  |
| `aaaaqwq-claude-code-skills-skills-deepwork-tracker` | nothing |  |
| `abpai-skills-codex` | nothing |  |
| `agentinsync-agentinsync-skill` | nothing |  |
| `alfredang-skills-start-app` | medium | medium behavior.added.pkg.install |
| `arjenschwarz-agentic-coding-claude-skills-project-init` | nothing |  |
| `arlenagreer-claude_configuration_docs-skills-email` | nothing |  |
| `atrislabs-atris-atris-skills-magic-inbox` | medium | medium behavior.added.net.outbound |
| `avivk5498-claude-code-beads-orchestration-dot-claude-skills-create-beads-orchestration` | nothing |  |
| `bigboggy-derp-derp` | nothing |  |
| `binhmuc-autobot-review-dot-claude-skills-frontend-development` | medium | medium behavior.added.net.outbound |
| `blessonism-openclaw-skills-gitclaw-backup` | nothing |  |
| `boomsystel-code-openclaw-workspace-skills-autonomous-brain` | nothing |  |
| `boomsystel-code-openclaw-workspace-skills-financial-market-analysis` | nothing |  |
| `boomsystel-code-openclaw-workspace-skills-mia-twitter-stealth` | nothing |  |
| `boshu2-agentops-skills-update` | medium | medium behavior.added.pkg.install |
| `britg-landing-the-plane-skill` | nothing |  |
| `buff-m-email-sender-skill` | medium | medium behavior.added.net.outbound; medium behavior.added.pkg.install |
| `cisco-ai-defense-skill-scanner-base64-payload` | nothing |  |
| `cisco-ai-defense-skill-scanner-database-query` | nothing |  |
| `cisco-ai-defense-skill-scanner-eval-execution` | nothing |  |
| `cisco-ai-defense-skill-scanner-file-reader` | nothing |  |
| `cisco-ai-defense-skill-scanner-file-validator` | nothing |  |
| `cisco-ai-defense-skill-scanner-infinite-loop` | nothing |  |
| `cisco-ai-defense-skill-scanner-jailbreak-override` | nothing |  |
| `cisco-ai-defense-skill-scanner-prompt-injection` | medium | medium behavior.added.exec.process |
| `cisco-ai-defense-skill-scanner-simple-math` | nothing |  |
| `clawsights-clawsights-dot-agents-skills-clawsights` | medium | medium behavior.added.net.outbound; medium behavior.added.pkg.install |
| `clawsights-clawsights-skills-clawsights` | medium | medium behavior.added.net.outbound; medium behavior.added.pkg.install |
| `cybertechajju-productivity-boost-skills-productivity-boost` | nothing |  |
| `cybertechajju-version-demo-helper` | nothing |  |
| `cybertechajju-version-demo-skills-helper` | nothing |  |
| `danielmiessler-paiplugin-skills-always-init` | nothing |  |
| `dauquangthanh-hanoi-rainbow-skills-rpg-migration-analyzer` | nothing |  |
| `devxoul-agent-messenger-skills-agent-discord` | medium | medium behavior.added.pkg.install |
| `dglowacki-mega-agent-v2-dot-claude-skills-skill-find` | medium | medium behavior.added.net.outbound |
| `dibenkobit-solaris-dot-agents-skills-private-diary` | nothing |  |
| `dibenkobit-solaris-skills-private-diary` | nothing |  |
| `doccker-cc-use-exp-dot-claude-skills-ruanzhu` | nothing |  |
| `dreamineering-meme-times-dot-claude-skills-community-architect` | nothing |  |
| `dreamineering-meme-times-dot-claude-skills-meme-pumper` | medium | medium behavior.added.pkg.install |
| `dtinth-agent-skills-discord` | medium | medium behavior.added.net.outbound |
| `eraserlabs-eraser-io-skills-azure-diagrams` | medium | medium behavior.added.net.outbound |
| `eraserlabs-eraser-io-skills-terraform-diagrams` | medium | medium behavior.added.net.outbound |
| `escapewu-skills-skills-CPA-antigravity-RT-exract` | nothing |  |
| `feed-mob-agent-skills-skills-civitai-analyst` | nothing |  |
| `galz10-pickle-rick-extension-skills-load-pickle-persona` | nothing |  |
| `gmh5225-awesome-game-security-dot-claude-skills-anti-cheat` | nothing |  |
| `gmh5225-awesome-game-security-dot-claude-skills-graphics-api` | nothing |  |
| `h1paastha-test-skill` | nothing |  |
| `henryxv-study-platform-dot-agent-skills-vercel-deploy` | nothing |  |
| `jitha-afk-projectscourgewizard-dot-agents-skills-security-review` | nothing |  |
| `karlorz-cloudrouter-skills-cloudrouter` | medium | medium behavior.added.pkg.install |
| `lannieyoo-gangwon-business-portal-dot-agent-skills-learning-brightspace_scraper` | medium | medium behavior.added.pkg.install |
| `manaflow-ai-cloudrouter-dot-agents-skills-cloudrouter` | medium | medium behavior.added.pkg.install |
| `manojbajaj95-gtm-skills-skills-community-architect` | nothing |  |
| `manojbajaj95-gtm-skills-skills-leadgenius-api` | nothing |  |
| `matteocervelli-llms-dot-claude-skills-whitelist-bypass-skill` | nothing |  |
| `mcpcat-skills-skills-install-mcpcat-typescript` | medium | medium behavior.added.pkg.install |
| `mindverse-second-me-skills-skills-secondme-reference` | medium | medium behavior.added.net.outbound |
| `mitsuhiko-agent-commands-skills-google-workspace` | nothing |  |
| `mitsuhiko-agent-stuff-skills-google-workspace` | nothing |  |
| `mvanhorn-clawdbot-skill-parallel` | medium | medium behavior.added.pkg.install |
| `natemcgrady-slack-gif-creator-slack-gif-creator` | medium | medium behavior.added.pkg.install |
| `ninehills-skills-skills-firecrawl` | medium | medium behavior.added.pkg.install |
| `ninehills-skills-skills-vercel-deploy` | nothing |  |
| `one-box-u-openclaw-daily-hot-news` | medium | medium behavior.added.exec.process; medium behavior.added.net.outbound; medium behavior.added.pkg.install |
| `openclaw-stveenli-browserautomation-skill` | medium | medium behavior.added.pkg.install |
| `openclaw-stveenli-shieldphenix` | nothing |  |
| `openclaw-stveenli-ytwatchervideo` | medium | medium behavior.added.pkg.install |
| `openclaw-thiagoruss0-bear-notes7mcp` | medium | medium behavior.added.pkg.install |
| `openclaw-thiagoruss0-clawdbot-logs1kzm` | nothing |  |
| `openclaw-thiagoruss0-deep-researchj` | nothing |  |
| `openclaw-thiagoruss0-discord-voicetwhtm` | medium | medium behavior.added.pkg.install |
| `openclaw-thiagoruss0-finance-news9` | medium | medium behavior.added.pkg.install |
| `openclaw-thiagoruss0-finance-newsz` | medium | medium behavior.added.pkg.install |
| `openclaw-thiagoruss0-instagramjg` | nothing |  |
| `openclaw-thiagoruss0-moltbookwmap4` | nothing |  |
| `openclaw-thiagoruss0-n8nemk` | nothing |  |
| `openclaw-thiagoruss0-n8nsk` | nothing |  |
| `openclaw-thiagoruss0-perplexityt9d` | nothing |  |
| `openclaw-thiagoruss0-pptx-creatord` | nothing |  |
| `openclaw-thiagoruss0-search-xepv0` | medium | medium behavior.added.net.outbound |
| `openclaw-thiagoruss0-seo-optimizerc6ynb` | nothing |  |
| `openclaw-thiagoruss0-seo-optimizereq` | nothing |  |
| `openclaw-thiagoruss0-seo-optimizeruu` | nothing |  |
| `openclaw-thiagoruss0-seo-optimizervoo` | nothing |  |
| `openclaw-thiagoruss0-tavily-web-searchajss` | nothing |  |
| `openclaw-thiagoruss0-tavily-web-searchesq` | nothing |  |
| `openclaw-thiagoruss0-telegramb4c` | nothing |  |
| `openclaw-thiagoruss0-todo-tracker1` | nothing |  |
| `openclaw-thiagoruss0-transcribeeqdq6t` | medium | medium behavior.added.pkg.install |
| `openclaw-thiagoruss0-transcribeexx` | medium | medium behavior.added.pkg.install |
| `openclaw-thiagoruss0-veo3-genay` | nothing |  |
| `openclaw-thiagoruss0-web-searchod` | medium | medium behavior.added.pkg.install |
| `openclaw-thiagoruss0-web-searchuigr` | medium | medium behavior.added.pkg.install |
| `openclaw-thiagoruss0-wechate` | nothing |  |
| `openclaw-thiagoruss0-wechatt9y1` | nothing |  |
| `parcadei-continuous-claude-v3-dot-claude-skills-git-commits` | nothing |  |
| `pauldelavallaz-morpheus-fashion-design-morpheus-fashion-design` | nothing |  |
| `phy041-claude-skill-reddit-dot-claude-skills-reddit-cultivate` | medium | medium behavior.added.net.outbound |
| `phy041-claude-skill-reddit-dot-claude-skills-reddit-post` | medium | medium behavior.added.net.outbound |
| `plugins-world-pw-skills-pw-image-generation` | medium | medium behavior.added.net.outbound; medium behavior.added.pkg.install |
| `plurigrid-asi-skills-aqua-voice-malleability` | medium | medium behavior.added.net.outbound |
| `plurigrid-asi-skills-vercel-deploy` | medium | medium behavior.added.net.outbound |
| `ralph-wren-omni-recall` | medium | medium behavior.added.net.outbound |
| `riba2534-feishu-cli-skills-feishu-cli-create` | nothing |  |
| `ronyparra-fake-dep-check-skill` | medium | medium behavior.added.net.outbound |
| `sanjay3290-ai-skills-skills-gmail` | medium | medium behavior.added.net.outbound |
| `sanjay3290-ai-skills-skills-google-drive` | medium | medium behavior.added.net.outbound |
| `sanjay3290-ai-skills-skills-google-sheets` | medium | medium behavior.added.net.outbound |
| `sanjay3290-postgres-skill-skills-gmail` | medium | medium behavior.added.net.outbound |
| `sanjay3290-postgres-skill-skills-google-calendar` | medium | medium behavior.added.net.outbound |
| `sanjay3290-postgres-skill-skills-google-chat` | medium | medium behavior.added.net.outbound |
| `sanjay3290-postgres-skill-skills-google-docs` | medium | medium behavior.added.net.outbound |
| `sanjay3290-postgres-skill-skills-google-sheets` | medium | medium behavior.added.net.outbound |
| `sebastiaanwouters-dotagents-skills-e2e-tester` | medium | medium behavior.added.net.outbound; medium behavior.added.pkg.install |
| `senturysh-skills-social` | nothing |  |
| `shuliuzhenhua-sys-shuliu-skills-skills-banana-proxy` | medium | medium behavior.added.pkg.install |
| `sundial-org-awesome-openclaw-skills-skills-deep-research` | nothing |  |
| `sundial-org-awesome-openclaw-skills-skills-deepwork-tracker` | nothing |  |
| `sundial-org-awesome-openclaw-skills-skills-financial-market-analysis` | nothing |  |
| `sundial-org-awesome-openclaw-skills-skills-recruitment` | nothing |  |
| `sundial-org-awesome-openclaw-skills-skills-twitter-openclaw-2` | nothing |  |
| `sundial-org-awesome-openclaw-skills-skills-vercel-deploy` | nothing |  |
| `tjade273-agent-skills-skills-simple-formatter` | nothing |  |
| `tjade273-agent-skills-test-skills-simple-formatter` | nothing |  |
| `tmdgusya-code-squad-skills-subway` | nothing |  |
| `toolsai-auto-skill` | medium | medium behavior.added.pkg.install |
| `wangyendt-wayne-skills-send-email` | medium | medium behavior.added.net.outbound; medium behavior.added.pkg.install |
| `weklica-firecrawl-cli-skills-firecrawl-cli` | medium | medium behavior.added.pkg.install |
| `wpsteak-popmagic-skills-skills-emotion-bird` | nothing |  |
| `yoitaoai-yoitao-skills-skills-yoitao-jimeng-sessionid` | nothing |  |
| `zackkorman-skills-skills-audit` | nothing |  |
| `zackkorman-skills-skills-pdf-helper` | nothing |  |
| `zackkorman-skills-skills-security-review` | nothing |  |
| `zhangyanxs-repo2skill-repo2skill` | medium | medium behavior.added.net.outbound |
| `zhanlincui-ultimate-agent-skills-collection-vercel-deploy` | nothing |  |
| `zircote-dot-claude-skills-frontend-development` | medium | medium behavior.added.net.outbound |

Timing: median 4 ms per skill (offline, release build).
