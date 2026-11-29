# rustpost-rules v1 sha256=52ca097c72cf5dff949f759f1ccb225a32b54f9932401aa7aae5c583f08c34d5
# {"rules":[{"id":"rc092","name":"Spam out","enabled":true,"match":"all","conditions":[{"field":"spam","op":"is","value":true}],"exceptions":[],"actions":[{"type":"discard"}],"stop":true},{"id":"rcf30","name":"Ham","enabled":true,"match":"all","conditions":[{"field":"spam","op":"is","value":false}],"exceptions":[],"actions":[{"type":"keyword","value":"ham"}],"stop":true}]}

require ["comparator-i;ascii-numeric", "imap4flags", "relational", "spamtest"];

# Rule 1: Spam out
if spamtest :value "ge" :comparator "i;ascii-numeric" "6" {
    discard;
    stop;
}

# Rule 2: Ham
if spamtest :value "lt" :comparator "i;ascii-numeric" "6" {
    addflag "ham";
    stop;
}
