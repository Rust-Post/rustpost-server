# rustpost-rules v1 sha256=e4f3508cbb280c097994adade8fd3883f664c3999bcda0038c8f95a38e3a3421
# {"rules":[{"id":"r00001","name":"From is not","enabled":true,"match":"all","conditions":[{"field":"from","op":"isNot","value":"ana@example.org"}],"exceptions":[],"actions":[{"type":"markRead"}],"stop":false}]}

require ["imap4flags"];

# Rule 1: From is not
if not address :all :is "from" "ana@example.org" {
    addflag "\\Seen";
}
