# rustpost-rules v1 sha256=63c295f3fb1302416b48790dfeca9ccb0ba40ed2937d05206be3ce479fa66a91
# {"rules":[{"id":"r00001","name":"Discard","enabled":true,"match":"all","conditions":[{"field":"from","op":"contains","value":"news@"}],"exceptions":[],"actions":[{"type":"discard"}],"stop":false}]}

# Rule 1: Discard
if address :all :contains "from" "news@" {
    discard;
}
