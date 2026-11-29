# rustpost-rules v1 sha256=994f9dbe167675b0e1244d670f052eb150e3b760f7e638641a5e20c31943a896
# {"rules":[{"id":"r00001","name":"All with exceptions","enabled":true,"match":"all","conditions":[{"field":"from","op":"contains","value":"news@"},{"field":"size","op":"over","bytes":1048576}],"exceptions":[{"field":"subject","op":"contains","value":"urgent"},{"field":"spam","op":"is","value":true}],"actions":[{"type":"markRead"}],"stop":false}]}

require ["comparator-i;ascii-numeric", "imap4flags", "relational", "spamtest"];

# Rule 1: All with exceptions
if allof (address :all :contains "from" "news@", size :over 1048576, not anyof (header :contains "subject" "urgent", spamtest :value "ge" :comparator "i;ascii-numeric" "6")) {
    addflag "\\Seen";
}
