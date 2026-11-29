# rustpost-rules v1 sha256=8333578ef06be83f704e04b1fa82d87b565808a6cbb5f7bd4a3a208f301735da
# {"rules":[{"id":"r00001","name":"One condition, one exception","enabled":true,"match":"all","conditions":[{"field":"from","op":"contains","value":"news@"}],"exceptions":[{"field":"subject","op":"contains","value":"urgent"}],"actions":[{"type":"markRead"}],"stop":false}]}

require ["imap4flags"];

# Rule 1: One condition, one exception
if allof (address :all :contains "from" "news@", not anyof (header :contains "subject" "urgent")) {
    addflag "\\Seen";
}
