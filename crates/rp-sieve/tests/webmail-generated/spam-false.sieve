# rustpost-rules v1 sha256=5be4229f89d59101d0a6aedcacf520c2aeb3c7ac8596c1ed9ec56231d71af8d2
# {"rules":[{"id":"r00001","name":"Not spam","enabled":true,"match":"all","conditions":[{"field":"spam","op":"is","value":false}],"exceptions":[],"actions":[{"type":"markRead"}],"stop":false}]}

require ["comparator-i;ascii-numeric", "imap4flags", "relational", "spamtest"];

# Rule 1: Not spam
if spamtest :value "lt" :comparator "i;ascii-numeric" "6" {
    addflag "\\Seen";
}
