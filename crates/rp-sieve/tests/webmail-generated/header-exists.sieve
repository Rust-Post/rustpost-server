# rustpost-rules v1 sha256=c0addce770aa9a8cf27faceb8ec569377e712653eb3327d4cabef834b19dc9b6
# {"rules":[{"id":"r00001","name":"Header exists","enabled":true,"match":"all","conditions":[{"field":"header","name":"X-Mailer","op":"exists"}],"exceptions":[],"actions":[{"type":"markRead"}],"stop":false}]}

require ["imap4flags"];

# Rule 1: Header exists
if exists "X-Mailer" {
    addflag "\\Seen";
}
