# rustpost-rules v1 sha256=353ccaaf826c4d175dae4121eea54bfeb00ed226a964c58befd6f852a749c42a
# {"rules":[{"id":"r00001","name":"Has no attachment","enabled":true,"match":"all","conditions":[{"field":"attachment","op":"is","value":false}],"exceptions":[],"actions":[{"type":"markRead"}],"stop":false}]}

require ["imap4flags", "vnd.rustpost.attachment"];

# Rule 1: Has no attachment
if not hasattachment {
    addflag "\\Seen";
}
