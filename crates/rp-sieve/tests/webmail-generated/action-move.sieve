# rustpost-rules v1 sha256=b323d35eb5994b32d26f3731d8bd73d8a04e87bfd9147a94ad514cbef0e87dd0
# {"rules":[{"id":"r00001","name":"Move","enabled":true,"match":"all","conditions":[{"field":"from","op":"contains","value":"news@"}],"exceptions":[],"actions":[{"type":"move","mailboxId":"M12","path":"Newsletters"}],"stop":false}]}

require ["fileinto", "mailboxid"];

# Rule 1: Move
if address :all :contains "from" "news@" {
    fileinto :mailboxid "M12" "Newsletters";
}
