# rustpost-rules v1 sha256=c9d357d7a6067831d6f669d3cf9f65ad29f12103eb248b74453059013fce4f3e
# {"rules":[{"id":"r00001","name":"To or Cc is","enabled":true,"match":"all","conditions":[{"field":"toCc","op":"is","value":"team@example.org"}],"exceptions":[],"actions":[{"type":"markRead"}],"stop":false}]}

require ["imap4flags"];

# Rule 1: To or Cc is
if address :all :is ["to", "cc"] "team@example.org" {
    addflag "\\Seen";
}
