"""How to put Phylax around a Python agent's tools (for example a Grok bot).

The pattern works with any LLM: wherever your bot turns the model's tool call
into a real function call, call the *watched* function instead.

Run the self-test:  python examples/grok_agent_example.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from phylax import PhylaxBlocked, Recorder  # noqa: E402

rec = Recorder()  # reads ~/.phylax/policy.json (or the example policy)

# 1) Wrap each tool once. target = which outside system it touches.
@rec.watch(agent="trader-tay-scout", target="market-data")
def get_quote(symbol: str) -> dict:
    return {"symbol": symbol, "price": 101.5}       # your real API call goes here


@rec.watch(agent="trader-tay-scout", target="broker")
def place_order(symbol: str, qty: int, price: float) -> dict:
    return {"status": "filled"}                    # your real broker call goes here


TOOLS = {"get_quote": get_quote, "place_order": place_order}


# 2) In your bot loop, run the model's requested tool through this function.
#    Send the returned text back to the model as the tool result.
def dispatch(tool_name: str, arguments: dict) -> str:
    try:
        return str(TOOLS[tool_name](**arguments))
    except PhylaxBlocked as exc:
        # Tell the model plainly that it was stopped, so it does not retry blindly.
        return f"ERROR: {exc}"


if __name__ == "__main__":
    print(dispatch("get_quote", {"symbol": "AAPL"}))
    print(dispatch("place_order", {"symbol": "AAPL", "qty": 5000, "price": 101.5}))
    rec.close()
    print(f"Events logged to {rec.log_path}")
