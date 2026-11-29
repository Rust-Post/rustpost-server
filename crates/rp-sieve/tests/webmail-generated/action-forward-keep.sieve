# rustpost-rules v1 sha256=3b7cae412d111dde907f63faca7fd318a85c59327534d5eafe961ba3a87f4d36
# {"rules":[{"id":"r00001","name":"Forward, keep a copy","enabled":true,"match":"all","conditions":[{"field":"from","op":"contains","value":"news@"}],"exceptions":[],"actions":[{"type":"forward","to":["ana@elsewhere.example","bo@elsewhere.example"],"keepCopy":true}],"stop":false}]}

require ["copy"];

# Rule 1: Forward, keep a copy
if address :all :contains "from" "news@" {
    redirect :copy "ana@elsewhere.example";
    redirect :copy "bo@elsewhere.example";
}
