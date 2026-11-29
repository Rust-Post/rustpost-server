# rustpost-rules v1 sha256=06f693fad8fa6ac1da4f8cec6fc35a88f6d2ceb7a6b7c0139ef1acbf54c1637a
# {"rules":[{"id":"r00001","name":"Spam","enabled":true,"match":"all","conditions":[{"field":"spam","op":"is","value":true}],"exceptions":[],"actions":[{"type":"markRead"}],"stop":false}]}

require ["comparator-i;ascii-numeric", "imap4flags", "relational", "spamtest"];

# Rule 1: Spam
if spamtest :value "ge" :comparator "i;ascii-numeric" "6" {
    addflag "\\Seen";
}
