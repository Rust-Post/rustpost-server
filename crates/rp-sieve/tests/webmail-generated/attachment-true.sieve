# rustpost-rules v1 sha256=5e6fe5e76bc4bd5a4927e8a01dc063b41ab9c20e4d5884aceb6ee539ccc46f5d
# {"rules":[{"id":"r00001","name":"Has an attachment","enabled":true,"match":"all","conditions":[{"field":"attachment","op":"is","value":true}],"exceptions":[],"actions":[{"type":"markRead"}],"stop":false}]}

require ["imap4flags", "vnd.rustpost.attachment"];

# Rule 1: Has an attachment
if hasattachment {
    addflag "\\Seen";
}
