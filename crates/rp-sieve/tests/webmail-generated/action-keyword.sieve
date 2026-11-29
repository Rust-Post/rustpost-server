# rustpost-rules v1 sha256=e271e9e75bfc437629f732e115c395c05facfe9d55e19bdbead41cf086ca20c8
# {"rules":[{"id":"r00001","name":"Keyword","enabled":true,"match":"all","conditions":[{"field":"from","op":"contains","value":"news@"}],"exceptions":[],"actions":[{"type":"keyword","value":"project-x"}],"stop":false}]}

require ["imap4flags"];

# Rule 1: Keyword
if address :all :contains "from" "news@" {
    addflag "project-x";
}
