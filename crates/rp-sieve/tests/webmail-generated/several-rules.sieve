# rustpost-rules v1 sha256=e8658e10e28fb8d3d979632d92f7298dc0bcad9e68aabe4bda69563efebbb9cc
# {"rules":[{"id":"r00001","name":"Newsletters","enabled":true,"match":"all","conditions":[{"field":"listId","op":"contains","value":"news.example.org"}],"exceptions":[],"actions":[{"type":"markRead"},{"type":"move","mailboxId":"M12","path":"Newsletters"}],"stop":true},{"id":"r00002","name":"Big","enabled":true,"match":"all","conditions":[{"field":"size","op":"over","bytes":10485760}],"exceptions":[],"actions":[{"type":"flag"}],"stop":false},{"id":"r00003","name":"Spam to trash","enabled":true,"match":"all","conditions":[{"field":"spam","op":"is","value":true}],"exceptions":[],"actions":[{"type":"delete"}],"stop":true},{"id":"r00004","name":"Paused","enabled":false,"match":"all","conditions":[{"field":"body","op":"contains","value":"lottery"}],"exceptions":[],"actions":[{"type":"discard"}],"stop":false}]}

require ["comparator-i;ascii-numeric", "fileinto", "imap4flags", "mailboxid", "relational", "spamtest", "special-use"];

# Rule 1: Newsletters
if header :contains "list-id" "news.example.org" {
    addflag "\\Seen";
    fileinto :mailboxid "M12" "Newsletters";
    stop;
}

# Rule 2: Big
if size :over 10485760 {
    addflag "\\Flagged";
}

# Rule 3: Spam to trash
if spamtest :value "ge" :comparator "i;ascii-numeric" "6" {
    fileinto :specialuse "\\Trash" "Trash";
    stop;
}

# Rule 4: Paused (disabled)
