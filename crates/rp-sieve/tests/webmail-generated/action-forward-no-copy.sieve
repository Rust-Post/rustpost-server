# rustpost-rules v1 sha256=66102fe815c11d3a1f210df84a6e4434d65f2750d93d9b67df43525d622fbf0e
# {"rules":[{"id":"r00001","name":"Forward","enabled":true,"match":"all","conditions":[{"field":"from","op":"contains","value":"news@"}],"exceptions":[],"actions":[{"type":"forward","to":["ana@elsewhere.example"],"keepCopy":false}],"stop":false}]}

# Rule 1: Forward
if address :all :contains "from" "news@" {
    redirect "ana@elsewhere.example";
}
