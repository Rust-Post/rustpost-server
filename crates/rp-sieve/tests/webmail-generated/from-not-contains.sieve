# rustpost-rules v1 sha256=1b2829e0ff1b30ea19025975f1b92858f6e53e7ae2df11440243530820fc2db2
# {"rules":[{"id":"r00001","name":"From does not contain","enabled":true,"match":"all","conditions":[{"field":"from","op":"notContains","value":"example.org"}],"exceptions":[],"actions":[{"type":"markRead"}],"stop":false}]}

require ["imap4flags"];

# Rule 1: From does not contain
if not address :all :contains "from" "example.org" {
    addflag "\\Seen";
}
