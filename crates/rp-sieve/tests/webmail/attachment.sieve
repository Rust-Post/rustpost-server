# rustpost-rules v1 sha256=c3da61de31caf49a03b11df25d3d6ab8b58648f52184cf27b2b59fc0b785873b
# {"rules":[{"id":"r6ce6","name":"Files","enabled":true,"match":"all","conditions":[{"field":"attachment","op":"is","value":true}],"exceptions":[],"actions":[{"type":"copy","mailboxId":"M14","path":"Archive/Files"}],"stop":true},{"id":"rccc1","name":"No files","enabled":true,"match":"all","conditions":[{"field":"attachment","op":"is","value":false}],"exceptions":[],"actions":[{"type":"markRead"}],"stop":true}]}

require ["copy", "fileinto", "imap4flags", "mailboxid", "vnd.rustpost.attachment"];

# Rule 1: Files
if hasattachment {
    fileinto :copy :mailboxid "M14" "Archive/Files";
    stop;
}

# Rule 2: No files
if not hasattachment {
    addflag "\\Seen";
    stop;
}
