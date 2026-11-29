# rustpost-rules v1 sha256=60e820cdc82da13ecce26a6de6047ab34ceffc576da51b17b08aaf94429d3ce2
# {"rules":[{"id":"r00001","name":"All","enabled":true,"match":"all","conditions":[{"field":"from","op":"contains","value":"news@"},{"field":"subject","op":"contains","value":"weekly"}],"exceptions":[],"actions":[{"type":"markRead"}],"stop":false}]}

require ["imap4flags"];

# Rule 1: All
if allof (address :all :contains "from" "news@", header :contains "subject" "weekly") {
    addflag "\\Seen";
}
