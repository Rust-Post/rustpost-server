# rustpost-rules v1 sha256=2a5dd4bda2a58ff9befbea7174a7f04109ea7af1e5920feb12f40e4654abfffa
# {"rules":[{"id":"r00001","name":"Subject is not","enabled":true,"match":"all","conditions":[{"field":"subject","op":"isNot","value":"Hello"}],"exceptions":[],"actions":[{"type":"markRead"}],"stop":false}]}

require ["imap4flags"];

# Rule 1: Subject is not
if not header :is "subject" "Hello" {
    addflag "\\Seen";
}
