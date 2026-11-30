using System;

namespace KeeperSecurity.Vault
{
    /// <summary>Shared parsing rules for NSF record field keys used by the SDK and command shells.</summary>
    public static class KeeperNSFFieldKey
    {
        public static bool IsCustom(string key) => key?.StartsWith("c.", StringComparison.OrdinalIgnoreCase) == true;

        public static bool IsStandard(string key) => key?.StartsWith("f.", StringComparison.OrdinalIgnoreCase) == true;

        // The first separator ends the type; later dots or colons belong to the label.
        public static int FindSeparator(string key)
        {
            if (key == null) return -1;
            var dot = key.IndexOf('.');
            var colon = key.IndexOf(':');
            return dot < 0 ? colon : colon < 0 ? dot : Math.Min(dot, colon);
        }

        // Used by both command shells for password generation token detection.
        public static string GetFieldType(string key)
        {
            if (key == null) return null;
            if (IsCustom(key) || IsStandard(key)) key = key.Substring(2);
            var separator = FindSeparator(key);
            return separator >= 0 ? key.Substring(0, separator) : key;
        }

        public static void Split(string key, out string fieldType, out string fieldLabel,
            out bool isCustom, out bool isStandard)
        {
            fieldType = key ?? string.Empty;
            fieldLabel = null;
            isCustom = false;
            isStandard = false;
            if (string.IsNullOrEmpty(key)) return;

            isCustom = IsCustom(key);
            isStandard = IsStandard(key);
            if (isCustom || isStandard)
            {
                key = key.Substring(2);
                fieldType = key;
                if (string.IsNullOrEmpty(key) || key[0] == '.' || key[0] == ':')
                    throw new ArgumentException("Missing field type or label.");
            }

            var separator = isCustom || isStandard ? FindSeparator(key) : key.IndexOf(':');
            if (separator <= 0)
            {
                if (isCustom && !RecordTypesConstants.TryGetRecordField(key, out _))
                {
                    fieldType = "text";
                    fieldLabel = key;
                }
                return;
            }

            fieldType = key.Substring(0, separator);
            fieldLabel = key.Substring(separator + 1);
            if ((isCustom || isStandard) && string.IsNullOrEmpty(fieldLabel))
                throw new ArgumentException("Missing field type or label.");
        }
    }
}
