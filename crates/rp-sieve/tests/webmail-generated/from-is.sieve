# rustpost-rules v1 sha256=2bd13cf5a52d8e7c842e5367d9b33b2a4eafb252c4d635d9768f62b4d145c8d1
# {"rules":[{"id":"r00001","name":"From is","enabled":true,"match":"all","conditions":[{"field":"from","op":"is","value":"ana@example.org"}],"exceptions":[],"actions":[{"type":"markRead"}],"stop":false}]}

require ["imap4flags"];

# Rule 1: From is
if address :all :is "from" "ana@example.org" {
    addflag "\\Seen";
}
