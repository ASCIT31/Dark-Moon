"""Review W19 M2 — legitimate web / API / AD / cloud commands whose BODY, HEADERS, QUERY STRING, PATH, LOOP or CODE holds a
number (or a « word:number ») that is also an OT port. None of them sends a byte to an OT port: the destination is the
URL authority (80, 443, 3000, 4000, 8080…). Synthetic targets only."""
OT = (102, 502, 1911, 2222, 2404, 3671, 4840, 4911, 7400, 7401, 13400, 15118, 20000, 29536, 30490, 44818, 47808)
B = "http://10.0.0.5:3000"
G = "http://10.0.0.5:4000/graphql"
CORPUS = []
for n in OT:
    CORPUS += [
        f"""curl -s -X POST {G} -H 'Content-Type: application/json' -d '{{"query":"{{ user(id:{n}){{ email }} }}"}}'""",
        f"""curl -s {B}/api/Products/{n}""",
        f"""curl -s '{B}/rest/products/search?q=a:{n}'""",
        f"""curl -s {B}/api/items -H 'X-Request-Id:{n}' -H 'Authorization: Bearer x'""",
        f"""curl -s -X PUT {B}/api/BasketItems/{n} -H 'Content-Type: application/json' -d '{{"quantity":{n}}}'""",
        f"""sqlmap -u '{B}/rest/track-order/1' --data 'orderId:{n}' --batch --level 1""",
    ]
CORPUS += [
    f"for id in 100 101 102 103; do curl -s {B}/api/Users/$id; done",
    f"for id in 500 501 502; do curl -s -o /dev/null -w '%{{http_code}}\\n' {B}/api/Orders/$id; done",
    f"bash -c 'for i in 4838 4839 4840; do curl -s {B}/api/Quantitys/$i; done'",
    f"seq 100 110 | xargs -I{{}} curl -s {B}/api/Feedbacks/{{}}",
    f"python3 -c \"import requests; print(requests.get('{B}/api', timeout=102).status_code)\"",
    f"python3 -c \"import requests; r=requests.post('{B}/rest/user/login', json={{'email':'a','password':'502'}}); print(r.text)\"",
    f"node -e \"fetch('{B}/rest/admin/application-version').then(r=>r.text()).then(console.log); setTimeout(()=>{{}},4840)\"",
    f"python3 -c \"import time,requests; requests.get('{B}/'); time.sleep(2); print(502)\"",
    "python3 -c \"import socket; s=socket.create_connection(('10.0.0.5',80)); s.send(b'GET /?id=502 HTTP/1.0\\r\\n\\r\\n'); print(s.recv(4096))\"",
    f"wget -q -O - --header 'X-Trace:20000' {B}/metrics",
    f"xh POST {B}/api/Feedbacks comment=test rating:=5 UserId:=102",
    f"http GET {B}/api/Users X-Request-Id:44818",
    f"ffuf -u {B}/api/Products/FUZZ -w /opt/darkmoon/wordlists/tiny.txt -H 'X-Shard:2404' -mc 200",
    f"hydra -l admin -P /opt/darkmoon/wordlists/tiny.txt 10.0.0.5 -s 3000 http-post-form '/rest/user/login:email=^USER^&password=^PASS^&otp=502:F=Invalid' -t 2",
    f"grpcurl -plaintext -d '{{\"id\": 502}}' 10.0.0.5:50051 orders.Orders/Get",
    "netexec smb 10.10.10.10 -u admin -p 'Pass:102'",
    "kerbrute userenum -d corp.lab --dc 10.10.10.10 users.txt -t 102",
    "aws s3 ls s3://bucket --max-items 502",
    "az vm list --query '[?location==`westeurope`]' --top 102",
    "gcloud compute instances list --limit 4840",
    f"curl -s -H 'Range: bytes=0-1911' {B}/ftp/legal.md",
    f"curl -s {B}/api/time -d '{{\"start\":\"10:20000\"}}'",
    f"curl -s -X POST {B}/api/Addresss -d 'zipCode:47808&city=Lyon'",
    f"curl -s '{B}/redirect?to=https://github.com/x&id=4911'",
]
