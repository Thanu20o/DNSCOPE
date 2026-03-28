import urllib.request
import json
import time

try:
    # Trigger a simulated attack to generate a log entry
    req = urllib.request.Request('http://127.0.0.1:5000/api/simulate', method='POST')
    with urllib.request.urlopen(req) as response:
        print("Simulated attack triggered.")

    time.sleep(1)

    # Fetch logs
    with urllib.request.urlopen('http://127.0.0.1:5000/api/logs') as response:
        data = json.loads(response.read().decode())
        if len(data) > 0:
            latest_log = data[-1]
            print("Latest log keys:", latest_log.keys())
            if 'score' in latest_log and 'details' in latest_log:
                print("SUCCESS: 'score' and 'details' fields are present.")
                print(f"Score: {latest_log['score']}")
            else:
                print("FAILURE: Missing 'score' or 'details' fields.")
        else:
            print("No logs found.")
except Exception as e:
    print(f"Error: {e}")
