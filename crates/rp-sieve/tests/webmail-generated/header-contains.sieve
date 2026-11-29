# rustpost-rules v1 sha256=d2a5abc3f3d4a3ca704f5026cea79372651d5019fc5f86572c61400aea2dd2f2
# {"rules":[{"id":"r00001","name":"Header contains","enabled":true,"match":"all","conditions":[{"field":"header","name":"X-Mailer","op":"contains","value":"Mutt"}],"exceptions":[],"actions":[{"type":"markRead"}],"stop":false}]}

require ["imap4flags"];

# Rule 1: Header contains
if header :contains "X-Mailer" "Mutt" {
    addflag "\\Seen";
}
