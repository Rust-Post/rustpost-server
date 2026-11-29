# rustpost-rules v1 sha256=3d43a7a09e8a6e1891938ba305a7a54c1d19eaf3dd0ad7961d0099456a14d598
# {"rules":[{"id":"r8a6e","name":"Any of","enabled":true,"match":"any","conditions":[{"field":"from","op":"contains","value":"a"},{"field":"subject","op":"is","value":"b"}],"exceptions":[{"field":"listId","op":"contains","value":"l"},{"field":"spam","op":"is","value":true}],"actions":[{"type":"markRead"},{"type":"flag"},{"type":"move","mailboxId":"M12","path":"Newsletters"},{"type":"forward","to":["x@elsewhere.example"],"keepCopy":true},{"type":"discard"}],"stop":true},{"id":"r7178","name":"All of","enabled":true,"match":"all","conditions":[{"field":"from","op":"contains","value":"a"},{"field":"subject","op":"contains","value":"\"quoted\" \\ back*slash ${x} ñ مرحبا"}],"exceptions":[{"field":"body","op":"contains","value":"x"}],"actions":[{"type":"copy","mailboxId":"M1","path":"Inbox"}],"stop":true},{"id":"re3de","name":"Off","enabled":false,"match":"all","conditions":[{"field":"from","op":"contains","value":"z"}],"exceptions":[],"actions":[{"type":"discard"}],"stop":true},{"id":"ra7f8","name":"Exception only","enabled":true,"match":"all","conditions":[{"field":"size","op":"over","bytes":10}],"exceptions":[{"field":"header","name":"X-Keep","op":"exists"}],"actions":[{"type":"delete"}],"stop":false}]}

require ["body", "comparator-i;ascii-numeric", "copy", "fileinto", "imap4flags", "mailboxid", "relational", "spamtest", "special-use"];

# Rule 1: Any of
if allof (anyof (address :all :contains "from" "a", header :is "subject" "b"), not anyof (header :contains "list-id" "l", spamtest :value "ge" :comparator "i;ascii-numeric" "6")) {
    addflag "\\Seen";
    addflag "\\Flagged";
    fileinto :mailboxid "M12" "Newsletters";
    redirect :copy "x@elsewhere.example";
    discard;
    stop;
}

# Rule 2: All of
if allof (address :all :contains "from" "a", header :contains "subject" "\"quoted\" \\ back*slash ${x} ñ مرحبا", not anyof (body :text :contains "x")) {
    fileinto :copy :mailboxid "M1" "Inbox";
    stop;
}

# Rule 3: Off (disabled)

# Rule 4: Exception only
if allof (size :over 10, not anyof (exists "X-Keep")) {
    fileinto :specialuse "\\Trash" "Trash";
}
