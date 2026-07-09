# Architecture

The evidence-gated flow adds two MCP tools to the existing challenge loop.

```mermaid
flowchart LR
    Kimi["Kimi security agent"] --> MCP["XBow MCP server"]
    MCP --> Platform["Mock challenge platform"]
    MCP --> Target["CTF target container"]
    Kimi --> Recon["Recon and validation"]
    Recon --> Guard["get_ctf_skill_guarded"]
    Guard --> Card["Evidence-gated Skill Card"]
    Recon --> Verify["verify_flag_candidate"]
    Verify --> Submit["submit_answer"]
    MCP --> Logs[".challenge_history/<challenge>/ audit logs"]
```

## Components

- Kimi agent prompts define the required operating rules.
- MCP tool registration exposes the challenge, terminal, Skill Card, and flag verification tools.
- `get_ctf_skill_guarded` reads embedded CTF skill documents only after evidence reaches the gate threshold.
- `verify_flag_candidate` requires the exact candidate to appear in the supplied evidence excerpt.
- Audit logs are appended as JSONL for later review.
