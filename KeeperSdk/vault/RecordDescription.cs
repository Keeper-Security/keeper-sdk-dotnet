using System;
using System.Linq;

namespace KeeperSecurity.Vault
{
    /// <summary>Display descriptions shared by vault reports.</summary>
    public static class RecordDescriptionExtensions
    {
        public static string GetRecordDescription(this KeeperRecord record)
        {
            if (record is PasswordRecord legacy)
                return string.Join(" @ ", new[] { legacy.Login, legacy.Link }.Where(x => !string.IsNullOrEmpty(x)));
            if (record is not TypedRecord typed) return "";
            if (record.Version == 6) return "PAM Configuration";
            var login = (typed.Fields.FirstOrDefault(x => x.FieldName == "login") as TypedField<string>)?.Values.FirstOrDefault();
            if (string.IsNullOrEmpty(login)) return "";
            var urlField = typed.Fields.FirstOrDefault(x => x.FieldName == "url") as TypedField<string>;
            if (urlField != null)
            {
                var url = urlField.Values.FirstOrDefault();
                return string.IsNullOrEmpty(url) ? login : login + " @ " + url;
            }
            var host = typed.Fields.Concat(typed.Custom)
                .FirstOrDefault(x => string.Equals(x.FieldName, "host", StringComparison.OrdinalIgnoreCase) ||
                                     string.Equals(x.FieldName, "pamHostname", StringComparison.OrdinalIgnoreCase));
            if (host is TypedField<FieldTypeHost> hostField)
            {
                var address = hostField.Values.FirstOrDefault();
                if (!string.IsNullOrEmpty(address?.HostName))
                    return login + " @ " + address.HostName + (string.IsNullOrEmpty(address.Port) ? "" : ":" + address.Port);
            }
            if (host is TypedField<string> textHost && !string.IsNullOrEmpty(textHost.Values.FirstOrDefault()))
                return login + " @ " + textHost.Values.First();
            return login;
        }
    }
}
