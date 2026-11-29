# rustpost-rules v1 sha256=121d5137ebb65795c3943ded7fcba49d70dab8e2479496a7cf300c01c9813be7
# {"rules":[{"id":"r00001","name":"Body does not contain","enabled":true,"match":"all","conditions":[{"field":"body","op":"notContains","value":"unsubscribe"}],"exceptions":[],"actions":[{"type":"markRead"}],"stop":false}]}

require ["body", "imap4flags"];

# Rule 1: Body does not contain
if not body :text :contains "unsubscribe" {
    addflag "\\Seen";
}
