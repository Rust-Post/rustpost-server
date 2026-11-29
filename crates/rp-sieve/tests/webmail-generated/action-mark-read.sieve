# rustpost-rules v1 sha256=686ecc61e94fc83d6ef53032c9ff6f798fe6aad34013d30560b133407d72d82a
# {"rules":[{"id":"r00001","name":"Mark as read","enabled":true,"match":"all","conditions":[{"field":"from","op":"contains","value":"news@"}],"exceptions":[],"actions":[{"type":"markRead"}],"stop":false}]}

require ["imap4flags"];

# Rule 1: Mark as read
if address :all :contains "from" "news@" {
    addflag "\\Seen";
}
