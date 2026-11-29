# rustpost-rules v1 sha256=b42ca5c014c27c2b0259d1e45d7a8c4349ff37ed05b735ea3e8ccba53e60971e
# {"rules":[{"id":"rd7b2","name":"Not hello","enabled":true,"match":"all","conditions":[{"field":"subject","op":"isNot","value":"hello"}],"exceptions":[],"actions":[{"type":"markRead"}],"stop":false}]}

require ["imap4flags"];

# Rule 1: Not hello
if not header :is "subject" "hello" {
    addflag "\\Seen";
}
