"""Run the QA-only HistoryCheck after installing the isolated debug APK."""
import subprocess

result = subprocess.check_output([
    "adb", "-s", "emulator-5554", "shell", "am", "instrument", "-w",
    "com.averixor.securegenerator.qa/com.averixor.securegenerator.HistoryCheck",
], timeout=240)
if b"result=PASS" not in result or b"INSTRUMENTATION_CODE: -1" not in result:
    raise SystemExit("Android HistoryCheck failed. Check instrumentation status.")
print("Android HistoryCheck passed")
