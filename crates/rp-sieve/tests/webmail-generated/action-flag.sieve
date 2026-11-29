# rustpost-rules v1 sha256=0cac0730fa29f4754174d19861c3dbf213bea2beaa7150dbf3ff7059d86d0234
# {"rules":[{"id":"r00001","name":"Flag","enabled":true,"match":"all","conditions":[{"field":"from","op":"contains","value":"news@"}],"exceptions":[],"actions":[{"type":"flag"}],"stop":false}]}

require ["imap4flags"];

# Rule 1: Flag
if address :all :contains "from" "news@" {
    addflag "\\Flagged";
}
