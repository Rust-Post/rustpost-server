# rustpost-rules v1 sha256=bc6405b8b0296658a3d1de7d4689536b7e08bdc93a51afa9d7a9e46156d48ca3
# {"rules":[{"id":"r00001","name":"Smaller than 10 KB","enabled":true,"match":"all","conditions":[{"field":"size","op":"under","bytes":10240}],"exceptions":[],"actions":[{"type":"markRead"}],"stop":false}]}

require ["imap4flags"];

# Rule 1: Smaller than 10 KB
if size :under 10240 {
    addflag "\\Seen";
}
