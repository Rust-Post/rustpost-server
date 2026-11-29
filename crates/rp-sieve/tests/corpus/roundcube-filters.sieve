require ["fileinto","imap4flags","copy","date","relational","variables","body"];
# rule:[Mailing lists]
if anyof (header :contains "list-id" "lists.example.org", header :contains "x-mailing-list" "dev")
{
	fileinto "Lists";
	stop;
}
# rule:[Invoices]
if allof (header :contains "subject" "invoice", address :domain :is "from" "billing.example.com")
{
	addflag "\\Flagged";
	fileinto :copy "Finance/Invoices";
}
# rule:[Old weekend mail]
if anyof (date :value "ge" :originalzone "date" "weekday" "6", date :is :originalzone "date" "weekday" "0")
{
	setflag "\\Seen";
}
# rule:[Body keyword]
if body :text :contains ["urgent", "asap"]
{
	addflag "$label1";
	keep;
}
