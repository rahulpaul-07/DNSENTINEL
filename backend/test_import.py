print("[*] Importing dependencies...")
import sys
import os
sys.path.append(os.getcwd())

print("[*] Importing main...")
try:
    import main
    print("[*] Successfully imported main")
except Exception as e:
    print(f"[!] Error importing main: {e}")
    import traceback
    traceback.print_exc()
