# rustpost-rules v1 sha256=9cfe50f7ff159653616de97ab5e0e7f774675786512f151836d7366311cdbc75
# {"rules":[{"id":"r00001","name":"From contains","enabled":true,"match":"all","conditions":[{"field":"from","op":"contains","value":"news@"}],"exceptions":[],"actions":[{"type":"markRead"}],"stop":false}]}

require ["imap4flags"];

# Rule 1: From contains
if address :all :contains "from" "news@" {
    addflag "\\Seen";
}
