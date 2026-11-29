# rustpost-rules v1 sha256=c844b68bd1def7051de07501a7ccf55fe7522bc90b04f46e85eba453a30d1912
# {"rules":[{"id":"r4873","name":"From news","enabled":true,"match":"all","conditions":[{"field":"from","op":"contains","value":"news@"}],"exceptions":[],"actions":[{"type":"move","mailboxId":"M12","path":"Newsletters"}],"stop":true}]}

require ["fileinto", "mailboxid"];

# Rule 1: From news
if address :all :contains "from" "news@" {
    fileinto :mailboxid "M12" "Newsletters";
    stop;
}
