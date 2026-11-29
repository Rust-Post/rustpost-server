# rustpost-rules v1 sha256=276658154374bc29f548bb793379892e0bab2386cee4f55096a1ad86174bab90
# {"rules":[{"id":"r00001","name":"Mailing list","enabled":true,"match":"all","conditions":[{"field":"listId","op":"contains","value":"news.example.org"}],"exceptions":[],"actions":[{"type":"markRead"}],"stop":false}]}

require ["imap4flags"];

# Rule 1: Mailing list
if header :contains "list-id" "news.example.org" {
    addflag "\\Seen";
}
