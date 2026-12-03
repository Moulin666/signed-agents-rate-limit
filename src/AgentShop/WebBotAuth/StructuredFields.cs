namespace AgentShop.WebBotAuth;

/// <summary>
/// Just enough RFC 8941 (Structured Field Values) parsing for this demo.
/// A real service should use a full parser.
/// </summary>
internal static class StructuredFields
{
    /// <summary>Splits a dictionary header into raw member values, keeping quotes, parens and byte sequences intact.</summary>
    public static Dictionary<string, string> SplitDictionary(string header)
    {
        var result = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var member in SplitTopLevel(header, ','))
        {
            var eq = member.IndexOf('=');
            if (eq <= 0) continue;
            result[member[..eq].Trim()] = member[(eq + 1)..].Trim();
        }
        return result;
    }

    /// <summary>Parses ("a" "b";key="x");p1=1;p2="v" into the raw component items and the parameters.</summary>
    public static (List<string> Components, Dictionary<string, string> Parameters)? ParseInnerList(string value)
    {
        if (!value.StartsWith('(')) return null;
        var close = FindClosingParen(value);
        if (close < 0) return null;

        var components = SplitTopLevel(value[1..close], ' ').Where(c => c.Length > 0).ToList();
        var parameters = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var p in SplitTopLevel(value[(close + 1)..], ';').Where(p => p.Length > 0))
        {
            var eq = p.IndexOf('=');
            if (eq <= 0) continue;
            parameters[p[..eq].Trim()] = p[(eq + 1)..].Trim().Trim('"');
        }
        return (components, parameters);
    }

    /// <summary>Returns the content of a String Item like "https://a";p=1, without quotes and parameters.</summary>
    public static string? StringItem(string value)
    {
        if (value.Length < 2 || value[0] != '"') return null;
        var end = value.IndexOf('"', 1);
        return end < 0 ? null : value[1..end];
    }

    private static int FindClosingParen(string s)
    {
        var inQuotes = false;
        for (var i = 1; i < s.Length; i++)
        {
            if (s[i] == '\\' && inQuotes) { i++; continue; }
            if (s[i] == '"') inQuotes = !inQuotes;
            else if (s[i] == ')' && !inQuotes) return i;
        }
        return -1;
    }

    private static List<string> SplitTopLevel(string s, char separator)
    {
        var parts = new List<string>();
        int depth = 0, start = 0;
        bool inQuotes = false, inBytes = false;
        for (var i = 0; i < s.Length; i++)
        {
            var c = s[i];
            if (inQuotes) { if (c == '\\') i++; else if (c == '"') inQuotes = false; continue; }
            if (c == '"') inQuotes = true;
            else if (c == ':') inBytes = !inBytes;
            else if (!inBytes && c == '(') depth++;
            else if (!inBytes && c == ')') depth--;
            else if (!inBytes && depth == 0 && c == separator)
            {
                parts.Add(s[start..i].Trim());
                start = i + 1;
            }
        }
        parts.Add(s[start..].Trim());
        return parts;
    }
}
