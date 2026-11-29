# rustpost-rules v1 sha256=e6d35e9f42309877fc6926d4cbd5b8cf5da9b501d5082d7cb0afce6b546f8b22
# {"rules":[{"id":"rc816","name":"Not external","enabled":true,"match":"all","conditions":[{"field":"subject","op":"notContains","value":"[ext]"}],"exceptions":[],"actions":[{"type":"markRead"}],"stop":true}]}

require ["imap4flags"];

# Rule 1: Not external
if not header :contains "subject" "[ext]" {
    addflag "\\Seen";
    stop;
}
