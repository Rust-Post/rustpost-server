# rustpost-rules v1 sha256=3965fa57a81a6ecb348cb6ef5ae277ea3c5319dc14355c354f70e0eebe678c55
# {"rules":[{"id":"r9087","name":"From boss","enabled":true,"match":"all","conditions":[{"field":"from","op":"is","value":"boss@example.org"}],"exceptions":[],"actions":[{"type":"flag"}],"stop":true}]}

require ["imap4flags"];

# Rule 1: From boss
if address :all :is "from" "boss@example.org" {
    addflag "\\Flagged";
    stop;
}
