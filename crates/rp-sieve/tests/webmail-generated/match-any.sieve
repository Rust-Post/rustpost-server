# rustpost-rules v1 sha256=8177bd204ad30db1357f1288a3a869fdfbbed7044ac5792e89d8c0a04307647f
# {"rules":[{"id":"r00001","name":"Any","enabled":true,"match":"any","conditions":[{"field":"from","op":"contains","value":"news@"},{"field":"listId","op":"contains","value":"news"}],"exceptions":[],"actions":[{"type":"markRead"}],"stop":false}]}

require ["imap4flags"];

# Rule 1: Any
if anyof (address :all :contains "from" "news@", header :contains "list-id" "news") {
    addflag "\\Seen";
}
