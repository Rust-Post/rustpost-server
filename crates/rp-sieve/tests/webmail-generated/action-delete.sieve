# rustpost-rules v1 sha256=fd5141b2650986f5de29843a0bf56ca2d3c7e59c0525187f97b7bd599c547daf
# {"rules":[{"id":"r00001","name":"Delete","enabled":true,"match":"all","conditions":[{"field":"from","op":"contains","value":"news@"}],"exceptions":[],"actions":[{"type":"delete"}],"stop":false}]}

require ["fileinto", "special-use"];

# Rule 1: Delete
if address :all :contains "from" "news@" {
    fileinto :specialuse "\\Trash" "Trash";
}
