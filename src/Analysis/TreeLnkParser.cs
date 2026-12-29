using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Linq;
namespace IR_Collect.Analysis
{
    internal sealed class LnkInfo
    {
        internal readonly Dictionary<string, string> Fields = new Dictionary<string, string>();
        /// <summary>True when LinkInfo gave no path and Fields["Path"] was taken from the shell item list.</summary>
        internal bool PathFromIdList;
    }
    internal sealed class TreeLnkFile
    {
        internal string FilePath;
        internal string Profile;
        internal string OriginalPath;
        internal string RelativePath;
    }
    internal sealed class TreeLnkParser
    {
        private const int HeaderSize = 76;
        private const int LinkFlagsOffset = 20;
        private const int TargetCreatedOffset = 28;
        private const int TargetAccessedOffset = 36;
        private const int TargetModifiedOffset = 44;
        private const int TargetSizeOffset = 52;
        private const int HasLinkTargetIDList = 1;
        private const int HasLinkInfo = 2;
        private const int IsUnicode = 128;
        private const int VolumeIDAndLocalBasePath = 1;
        private const int CommonNetworkRelativeLink = 2;
        internal const string IdListPathNote = "Path comes from the shell item list (LinkTargetIDList), not from LinkInfo";
        private readonly byte[] b;
        private readonly Dictionary<string, string> r;
        private Func<int, int, string> ansi;
        private Func<int, int> u;
        private Func<int, int, bool, string> str;
        private Action<string, int> time;
        private int flags;
        private int pos;
        private TreeLnkIdListResult idList;
        private TreeLnkParser(byte[] bytes, LnkInfo result)
        {
            b = bytes;
            r = result.Fields;
            ansi = (offset,length) =>
            {
                var text = new StringBuilder(length);
                bool nonAscii = false;
                for (int i = offset; i < offset + length; i++)
                {
                    nonAscii |= b[i] >= 128;
                    text.Append(b[i] < 128 ? (char)b[i] : '?');
                }
                string note;
                r.TryGetValue("ParserNote", out note);
                if (nonAscii && (string.IsNullOrEmpty(note) || !note.Contains("ANSI path, source code page unknown")))
                r["ParserNote"] = string.IsNullOrEmpty(note) ? "ANSI path, source code page unknown" : note + "; ANSI path, source code page unknown";
                if (nonAscii)
                {
                    string raw;
                    r.TryGetValue("RawBytesHex", out raw);
                    r["RawBytesHex"] = (string.IsNullOrEmpty(raw) ? "" : raw + "; ") + offset + ":" + BitConverter.ToString(b,offset,length).Replace("-", "");
                }
                return text.ToString();
            };
            u = p => checked((int)BitConverter.ToUInt32(b,p));
            str = (p,end,wide) =>
            {
                if(p < 0 || end > b.Length || p >= end) throw new InvalidDataException();
                int q=p, step=wide?2:1;
                while(q <= end-step)
                {
                    if(b[q]==0 && (!wide || b[q+1]==0)) return (wide ? Encoding.Unicode.GetString(b,p,q-p) : ansi(p,q-p));
                    q+=step;
                }
                throw new InvalidDataException();
            };
            time = (key,p) =>
            {
                long t=BitConverter.ToInt64(b,p);
                if(t!=0)
                {
                    try
                    {
                        r[key]=DateTime.FromFileTimeUtc(t).ToString("o");
                    }
                    catch(ArgumentOutOfRangeException)
                    {
                        r[key]="";
                        r["ParserNote"]="Invalid target FILETIME";
                    }
                }
            };
        }
        internal static LnkInfo Parse(byte[] bytes)
        {
            var result = new LnkInfo();
            try
            {
                if (bytes == null || bytes.Length < HeaderSize || bytes.Length > 1048576 ||
                BitConverter.ToUInt32(bytes, 0) != HeaderSize ||
                new Guid(new ArraySegment<byte>(bytes, 4, 16).ToArray()) != new Guid("00021401-0000-0000-C000-000000000046"))
                return result;
                var parser = new TreeLnkParser(bytes, result);
                parser.ReadHeader();
                parser.ReadLinkInfo();
                parser.ReadStringData();
                parser.ApplyIdList(result);
                foreach (string key in result.Fields.Keys.ToArray())
                {
                    int cap = key == "RawBytesHex" ? 8192 : 4096;
                    if (result.Fields[key].Length <= cap) continue;
                    if (char.IsHighSurrogate(result.Fields[key][cap - 1])) cap--;
                    result.Fields[key] = result.Fields[key].Substring(0, cap);
                    result.Fields[key + "Note"] = "Truncated to " + cap + " characters";
                }
                return result;
            }
            catch (Exception)
            {
                return new LnkInfo();
            }
        }
        private void ReadHeader()
        {
            time("TargetCreated",TargetCreatedOffset);
            time("TargetAccessed",TargetAccessedOffset);
            time("TargetModified",TargetModifiedOffset);
            r["TargetSize"]=BitConverter.ToUInt32(b,TargetSizeOffset).ToString(System.Globalization.CultureInfo.InvariantCulture);
            flags=u(LinkFlagsOffset);
            pos=HeaderSize;
            if((flags&HasLinkTargetIDList)!=0)
            {
                int n=BitConverter.ToUInt16(b,pos);
                int listEnd=checked(pos+2+n);
                if(listEnd>b.Length) throw new InvalidDataException();
                // Never throws: a damaged item list leaves the rest of the shortcut readable.
                idList=TreeLnkIdList.Decode(b,pos+2,listEnd);
                pos=listEnd;
            }
        }
        // Runs after LinkInfo, so a LinkInfo path always wins; the decoded list is kept as its own field.
        private void ApplyIdList(LnkInfo result)
        {
            if(idList==null) return;
            if(idList.Note!=null) AddNote(idList.Note);
            if(idList.DecodedSegments==0) return;
            r["IdListPath"]=idList.DisplayPath;
            r["IdListKinds"]=idList.Kinds;
            string path;
            // A partial list, one with an <unknown> item, or one whose shell path is not clean (PathCandidate null)
            // does not name the target: IdListPath only, with the reason in ParserNote.
            if(r.TryGetValue("Path",out path) && !string.IsNullOrWhiteSpace(path)) return;
            if(idList.PathCandidate==null)
            {
                if(idList.PathRejected) AddNote(TreeLnkIdList.NotUsedAsPathNote);
                return;
            }
            r["Path"]=idList.PathCandidate;
            result.PathFromIdList=true;
            AddNote(IdListPathNote);
        }
        private void AddNote(string note)
        {
            string current;
            r.TryGetValue("ParserNote", out current);
            r["ParserNote"]=string.IsNullOrEmpty(current) ? note : current + "; " + note;
        }
        private void ReadLinkInfo()
        {
            if((flags&HasLinkInfo)!=0)
            {
                int size=u(pos), header=u(pos+4), end=checked(pos+size);
                if(size<28 || header<28 || header>size || end>b.Length) throw new InvalidDataException();
                Func<int,bool,string> field=(offset,wide)=>
                {
                    int n=u(pos+offset);
                    if(n==0)return "";
                    if(n<header || n>=size)throw new InvalidDataException();
                    return str(pos+n,end,wide);
                }
                ;
                int info=u(pos+8);
                string local="",share="",suffix=header>=36 && u(pos+32)!=0?field(32,true):field(24,false);
                if((info&VolumeIDAndLocalBasePath)!=0)
                {
                    local=header>=36 && u(pos+28)!=0?field(28,true):field(16,false);
                    ReadVolumeId(end, header);
                }
                if((info&CommonNetworkRelativeLink)!=0)
                {
                    share = ReadNetwork(end, header);
                }
                r["LocalBasePath"]=local;
                r["CommonPathSuffix"]=suffix;
                string root=local.Length>0?local:share;
                r["Path"]=root + (root.Length > 0 && suffix.Length > 0 && !root.EndsWith("\\") && !suffix.StartsWith("\\") ? "\\" : "") + suffix;
                pos=end;
            }
        }
        private void ReadVolumeId(int end, int header)
        {
            int v=checked(pos+u(pos+12));
            if(v<pos+header || v>end-16)throw new InvalidDataException();
            int ve=checked(v+u(v));
            if(ve>end || ve<v+16)throw new InvalidDataException();
            int drive=u(v+4);
            r["DriveType"]=drive==2?"removable":drive==3?"fixed":drive==4?"network":drive==5?"CD-ROM":"unknown";
            r["VolumeSerial"]=BitConverter.ToUInt32(b,v+8).ToString("X8");
            int label=u(v+12);
            bool wide=label==20;
            if(wide)
            {
                if(ve<v+20)throw new InvalidDataException();
                label=u(v+16);
            }
            if(label<(wide?20:16))throw new InvalidDataException();
            r["VolumeLabel"]=str(checked(v+label),ve,wide);
        }
        private string ReadNetwork(int end, int header)
        {
            int n=checked(pos+u(pos+20));
            if(n<pos+header || n>end-20)throw new InvalidDataException();
            int ne=checked(n+u(n)), off=u(n+8);
            if(ne>end || ne<n+20)throw new InvalidDataException();
            bool wide=off>20;
            if(wide)
            {
                if(ne<n+28)throw new InvalidDataException();
                off=u(n+20);
            }
            if(off<(wide?28:20))throw new InvalidDataException();
            string share=str(checked(n+off),ne,wide);
            r["NetworkShare"]=share;
            r["DriveType"]="network";
            return share;
        }
        private void ReadStringData()
        {
            string[] keys=
            {
                "Description","RelativePath","WorkingDirectory","Arguments","IconLocation"
            };
            for(int i=0;i<5;i++) if((flags&(4<<i))!=0)
            {
                int count=BitConverter.ToUInt16(b,pos);
                pos+=2;
                int bytes=checked(count*((flags&IsUnicode)!=0?2:1));
                if(bytes>b.Length-pos)throw new InvalidDataException();
                r[keys[i]]=((flags&IsUnicode)!=0 ? Encoding.Unicode.GetString(b,pos,bytes) : ansi(pos,bytes));
                pos+=bytes;
            }
        }
    }
}

