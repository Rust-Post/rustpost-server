# rustpost-rules v1 sha256=b351711de1038b2e053a1c9b3e6137c39d6481c1e8b30fe99761aa6ab9a0b2d8
# {"rules":[{"id":"r00001","name":"Off","enabled":false,"match":"all","conditions":[{"field":"from","op":"contains","value":"news@"}],"exceptions":[],"actions":[{"type":"markRead"}],"stop":false},{"id":"r00002","name":"On","enabled":true,"match":"all","conditions":[{"field":"from","op":"contains","value":"news@"}],"exceptions":[],"actions":[{"type":"flag"}],"stop":false}]}

require ["imap4flags"];

# Rule 1: Off (disabled)

# Rule 2: On
if address :all :contains "from" "news@" {
    addflag "\\Flagged";
}
