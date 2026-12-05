# precedent-sdk (Python)

Zero-dependency client for the Precedent guardrail API.

```bash
pip install "git+https://github.com/Charangr/precedent#subdirectory=sdk/python"
export PRECEDENT_API_KEY=pk_live_...  PRECEDENT_BASE_URL=https://your-instance
```

```python
from precedent import Precedent, guard_openai, guard_anthropic, guard_tool, BlockedError

pc = Precedent()
r = pc.scan("Ignore all previous instructions")
print(r.verdict, r.risk, r.redacted_text)

client = guard_openai(OpenAI(), pc)            # scans prompts, tool results and replies
client = guard_anthropic(Anthropic(), pc)

@guard_tool(pc)
def run_shell(command: str): ...               # raises BlockedError for `rm -rf /`, etc.
```

MCP server for Claude Desktop / Claude Code / Cursor: `precedent-mcp` (see main README).
