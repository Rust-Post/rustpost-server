# rustpost-rules v1 sha256=95d4bee3aededcbab89d6a422b7d155234547efb7701e361a73cbfd0a1aed5da
# {"rules":[{"id":"r00001","name":"To or Cc contains","enabled":true,"match":"all","conditions":[{"field":"toCc","op":"contains","value":"team@example.org"}],"exceptions":[],"actions":[{"type":"markRead"}],"stop":false}]}

require ["imap4flags"];

# Rule 1: To or Cc contains
if address :all :contains ["to", "cc"] "team@example.org" {
    addflag "\\Seen";
}
