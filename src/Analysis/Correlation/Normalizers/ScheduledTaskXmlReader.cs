using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Xml;
using System.Xml.Linq;

namespace IR_Collect.Analysis.Correlation.Normalizers
{
    internal sealed class XmlDepthExceededException : XmlException
    {
        internal XmlDepthExceededException(int maxDepth)
            : base("XML nesting depth exceeds limit of " + maxDepth + ".")
        {
        }
    }

    internal static class ScheduledTaskXmlReader
    {
        internal const int MaxXmlDepth = 32;

        internal static XDocument ParseSafeXml(string xml, long maxCharacters)
        {
            var settings = new XmlReaderSettings
            {
                DtdProcessing = DtdProcessing.Prohibit,
                XmlResolver = null,
                MaxCharactersInDocument = maxCharacters,
                MaxCharactersFromEntities = 1024,
                IgnoreWhitespace = true
            };
            using (var sr = new StringReader(xml))
            using (XmlReader reader = XmlReader.Create(sr, settings))
                return LoadBoundedXDocument(reader, MaxXmlDepth);
        }

        private static XNamespace NamespaceOf(string namespaceUri, Dictionary<string, XNamespace> namespaces)
        {
            if (string.IsNullOrEmpty(namespaceUri)) return XNamespace.None;
            XNamespace value;
            if (!namespaces.TryGetValue(namespaceUri, out value))
            {
                value = XNamespace.Get(namespaceUri);
                namespaces.Add(namespaceUri, value);
            }
            return value;
        }

        /// <summary>Compares strings by instance, so a lookup never reads the characters of a long namespace.</summary>
        private sealed class SameInstanceComparer : IEqualityComparer<string>
        {
            internal static readonly SameInstanceComparer Instance = new SameInstanceComparer();
            public bool Equals(string x, string y) { return ReferenceEquals(x, y); }
            public int GetHashCode(string value) { return System.Runtime.CompilerServices.RuntimeHelpers.GetHashCode(value); }
        }

        /// <summary>Builds the document without recursion. Pass a reader from XmlReader.Create: the namespace cache relies on
        /// its name table returning one string instance per namespace.</summary>
        internal static XDocument LoadBoundedXDocument(XmlReader reader, int maxDepth)
        {
            var doc = new XDocument();
            var stack = new Stack<XElement>();
            // XmlReader returns the same string instance for a namespace it has seen (name table), so each
            // namespace is turned into an XNamespace once per document, not once per element.
            var namespaces = new Dictionary<string, XNamespace>(SameInstanceComparer.Instance);
            while (reader.Read())
            {
                if (reader.Depth > maxDepth || (reader.NodeType == XmlNodeType.Element && reader.Depth >= maxDepth))
                    throw new XmlDepthExceededException(maxDepth);
                switch (reader.NodeType)
                {
                    case XmlNodeType.Element:
                        var element = new XElement(NamespaceOf(reader.NamespaceURI, namespaces).GetName(reader.LocalName));
                        if (stack.Count == 0)
                        {
                            if (doc.Root != null)
                                throw new XmlException("Multiple root elements.");
                            doc.Add(element);
                        }
                        else
                        {
                            stack.Peek().Add(element);
                        }
                        if (!reader.IsEmptyElement)
                            stack.Push(element);
                        break;
                    case XmlNodeType.EndElement:
                        if (stack.Count > 0) stack.Pop();
                        break;
                    case XmlNodeType.CDATA:
                        if (stack.Count > 0)
                            stack.Peek().Add(new XCData(reader.Value));
                        break;
                    case XmlNodeType.Text:
                    case XmlNodeType.SignificantWhitespace:
                    case XmlNodeType.Whitespace:
                        if (stack.Count > 0)
                            stack.Peek().Add(new XText(reader.Value));
                        break;
                }
            }
            if (doc.Root == null)
                throw new XmlException("Root element is missing.");
            return doc;
        }

        internal static string ElementValue(XElement element)
        {
            if (element == null) return "";
            XNode node = element.FirstNode;
            if (node == null) return "";
            XText singleText = node as XText;
            if (singleText != null && node.NextNode == null)
                return singleText.Value;

            var sb = new StringBuilder();
            XNode current = node;
            while (current != null)
            {
                XText text = current as XText;
                if (text != null)
                {
                    sb.Append(text.Value);
                }
                else
                {
                    XElement child = current as XElement;
                    if (child != null && child.FirstNode != null)
                    {
                        current = child.FirstNode;
                        continue;
                    }
                }

                while (current != null)
                {
                    if (current.NextNode != null)
                    {
                        current = current.NextNode;
                        break;
                    }
                    XElement parent = current.Parent;
                    if (parent == null || ReferenceEquals(parent, element))
                    {
                        current = null;
                        break;
                    }
                    current = parent;
                }
            }
            return sb.ToString();
        }

        internal static bool HasNonWhitespaceValue(XElement element)
        {
            if (element == null) return false;
            XNode current = element.FirstNode;
            while (current != null)
            {
                XText text = current as XText;
                if (text != null)
                {
                    string value = text.Value;
                    for (int i = 0; i < value.Length; i++)
                    {
                        if (!char.IsWhiteSpace(value[i])) return true;
                    }
                }
                else
                {
                    XElement child = current as XElement;
                    if (child != null && child.FirstNode != null)
                    {
                        current = child.FirstNode;
                        continue;
                    }
                }

                while (current != null)
                {
                    if (current.NextNode != null)
                    {
                        current = current.NextNode;
                        break;
                    }
                    XElement parent = current.Parent;
                    if (parent == null || ReferenceEquals(parent, element))
                    {
                        current = null;
                        break;
                    }
                    current = parent;
                }
            }
            return false;
        }

        internal static long FactTextCost(Fact fact)
        {
            if (fact == null) return 0;
            long cost = 0;
            for (int i = 0; i < fact.EntityRefs.Count; i++)
            {
                EntityRef entity = fact.EntityRefs[i];
                if (entity == null) continue;
                cost += 2L * ((entity.Type ?? "").Length + (entity.Value ?? "").Length);
            }
            cost += 2L * (fact.ParserNote ?? "").Length;
            cost += 2L * (fact.Details ?? "").Length;
            cost += 2L * (fact.RawRef ?? "").Length;
            cost += 2L * (fact.SourceFile ?? "").Length;
            return cost;
        }

        internal static XElement Child(XElement parent, string localName)
        {
            return parent == null ? null : parent.Elements().FirstOrDefault(el => el.Name.LocalName == localName);
        }

        internal static XElement Child(XElement parent, string localName, out bool hasDuplicate)
        {
            hasDuplicate = false;
            if (parent == null) return null;
            XElement first = null;
            foreach (XElement el in parent.Elements())
            {
                if (el.Name.LocalName != localName) continue;
                if (first == null)
                {
                    first = el;
                }
                else
                {
                    hasDuplicate = true;
                    break;
                }
            }
            return first;
        }

        internal static XElement FirstDescendant(XElement parent, string localName)
        {
            return parent == null ? null : parent.Descendants().FirstOrDefault(el => el.Name.LocalName == localName);
        }

        internal static Fact CreateBaseTaskFact(string id, DateTime time, string sourceFile, string command, string details)
        {
            var fact = new Fact(id, time, ScheduledTaskNormalizer.SourceName, "Scheduled");
            fact.SourceFile = sourceFile;
            fact.ParseLevel = FactProvenanceMetadata.StructuredXmlParseLevel;
            fact.Details = details;
            fact.AddEntity("Path", command.Trim());
            return fact;
        }
    }
}
