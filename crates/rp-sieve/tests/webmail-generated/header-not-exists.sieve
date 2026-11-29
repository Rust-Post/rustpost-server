# rustpost-rules v1 sha256=e73eade34e6d6358918941e938b3f7493c2f2f703efb2e891b148142edeb49dc
# {"rules":[{"id":"r00001","name":"Header does not exist","enabled":true,"match":"all","conditions":[{"field":"header","name":"X-Mailer","op":"notExists"}],"exceptions":[],"actions":[{"type":"markRead"}],"stop":false}]}

require ["imap4flags"];

# Rule 1: Header does not exist
if not exists "X-Mailer" {
    addflag "\\Seen";
}
