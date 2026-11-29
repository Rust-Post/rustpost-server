require ["fileinto", "reject", "envelope", "imap4flags", "body", "copy", "mailbox"];

# Sorting by sender
if address :is :domain "from" ["example.com", "example.net"]
{
  fileinto :create "Work/Clients";
  stop;
}

if envelope :all :is "to" "me+shop@example.org"
{
  fileinto "Shopping";
}
elsif header :matches "subject" ["*[SPAM]*", "*viagra*"]
{
  discard;
  stop;
}
elsif not exists ["from", "date"]
{
  reject text:
Your message does not have From or Date headers.
.
;
}

if size :over 10M
{
  addflag ["\\Flagged", "$Large"];
  redirect :copy "archive@example.org";
}
