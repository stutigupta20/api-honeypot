
import json,csv
with open("data/honeypot.log") as f, open("data/honeypot.csv",'w',newline='') as out:
    w=csv.writer(out); w.writerow(["ts","src_ip","path","method"])
    for line in f:
        j=json.loads(line)
        w.writerow([j.get("ts"), j.get("src_ip"), j.get("path"), j.get("method")])
print("wrote data/honeypot.csv")

