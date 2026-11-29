# rustpost-rules v1 sha256=5e14543e85951e6dda4b5d71aebf89c4b64d5a218bf89fcd6465d0ce1946645a
# {"rules":[{"id":"r00001","name":"Body contains","enabled":true,"match":"all","conditions":[{"field":"body","op":"contains","value":"unsubscribe"}],"exceptions":[],"actions":[{"type":"markRead"}],"stop":false}]}

require ["body", "imap4flags"];

# Rule 1: Body contains
if body :text :contains "unsubscribe" {
    addflag "\\Seen";
}
