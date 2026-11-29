# rustpost-rules v1 sha256=ee7d3c01959599d6c62631a4978d907d7d772791d1a613b6149308c76571a83e
# {"rules":[{"id":"r00001","name":"Stop","enabled":true,"match":"all","conditions":[{"field":"from","op":"contains","value":"news@"}],"exceptions":[],"actions":[{"type":"markRead"}],"stop":true}]}

require ["imap4flags"];

# Rule 1: Stop
if address :all :contains "from" "news@" {
    addflag "\\Seen";
    stop;
}
