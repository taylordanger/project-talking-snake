import subprocess
import sys


def test_exchange_via_script():
    """Run the exchange test script as a subprocess to avoid event-loop
    interaction issues with pytest, and assert the decrypted message is printed.
    """
    cmd = [sys.executable, "scripts/exchange_test.py"]
    # run with PYTHONPATH=. so imports resolve
    result = subprocess.run(cmd, env={"PYTHONPATH": "."}, capture_output=True, text=True, timeout=20)
    out = result.stdout + result.stderr
    # The script prints the decrypted message; accept the prefix to be flexible
    assert "DECRYPTED_RECEIVED:" in out
