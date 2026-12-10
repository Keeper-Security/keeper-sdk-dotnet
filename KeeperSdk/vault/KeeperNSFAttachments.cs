using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using Google.Protobuf;
using KeeperSecurity.Authentication;
using KeeperSecurity.Utils;

namespace KeeperSecurity.Vault
{
    /// <summary>
    /// A file attached to a Keeper NSF record. The file is a child NSF record linked to its parent record.
    /// </summary>
    public class KeeperNSFAttachment : IAttachment
    {
        /// <inheritdoc/>
        public string Id { get; internal set; }

        /// <inheritdoc/>
        public string Name { get; internal set; }

        /// <inheritdoc/>
        public string Title { get; internal set; }

        /// <inheritdoc/>
        public string MimeType { get; internal set; }

        /// <inheritdoc/>
        public long Size { get; internal set; }

        /// <inheritdoc/>
        public DateTimeOffset LastModified { get; internal set; }

        /// <inheritdoc/>
        public byte[] AttachmentKey { get; internal set; }
    }

    public partial class VaultOnline
    {
        /// <summary>
        /// Returns the files attached to a Keeper NSF record.
        /// </summary>
        /// <param name="record">Keeper NSF record.</param>
        /// <returns>Attachments the current user can decrypt. Linked records that are not files are skipped.</returns>
        public IEnumerable<IAttachment> RecordAttachments(KeeperNSFRecord record)
        {
            if (record == null) yield break;

            var links = Storage.KdRecordLinks.GetLinksForSubject(record.RecordUid);
            foreach (var link in links)
            {
                if (string.IsNullOrEmpty(link.ChildRecordUid)) continue;
                if (!TryGetKeeperNSFRecord(link.ChildRecordUid, out var child)) continue;
                if (child.RecordKey == null) continue;
                if (!string.Equals(child.Type, "file", StringComparison.OrdinalIgnoreCase) && child.FileSize <= 0) continue;

                var name = child.Data?.Name;
                var title = child.Data?.Title;
                string mimeType = null;
                try
                {
                    var extension = Path.GetExtension(name ?? title ?? "");
                    if (!string.IsNullOrEmpty(extension))
                    {
                        mimeType = MimeTypes.MimeTypeMap.GetMimeType(extension);
                    }
                }
                catch (Exception e)
                {
                    // An unknown or invalid file name only means the MIME type is not detected.
                    Trace.TraceWarning($"KeeperNSF: Cannot detect MIME type of attachment {child.RecordUid}: {e.Message}");
                }

                yield return new KeeperNSFAttachment
                {
                    Id = child.RecordUid,
                    Name = name ?? title,
                    Title = title ?? name,
                    MimeType = mimeType,
                    Size = child.FileSize,
                    LastModified = child.ClientModifiedTime > 0
                        ? DateTimeOffset.FromUnixTimeMilliseconds(child.ClientModifiedTime)
                        : default,
                    AttachmentKey = child.RecordKey,
                };
            }
        }

        /// <summary>
        /// Downloads and decrypts a file attached to a Keeper NSF record.
        /// </summary>
        /// <param name="record">Keeper NSF record.</param>
        /// <param name="attachment">Attachment name, title or ID. Empty selects the first attachment.</param>
        /// <param name="destination">Writable stream.</param>
        public async Task DownloadAttachment(KeeperNSFRecord record, string attachment, Stream destination)
        {
            if (record == null) throw new ArgumentNullException(nameof(record));
            if (destination == null) throw new ArgumentNullException(nameof(destination));

            var atta = RecordAttachments(record)
                .FirstOrDefault(x => string.IsNullOrEmpty(attachment) ||
                                     attachment == x.Id || attachment == x.Name || attachment == x.Title);
            if (atta == null)
            {
                throw new KeeperInvalidParameter("Vault::DownloadAttachment", "attachment", attachment, "not found");
            }

            var rq = new Records.FilesGetRequest
            {
                ForThumbnails = false
            };
            rq.RecordUids.Add(ByteString.CopyFrom(atta.Id.Base64UrlDecode()));
            var rs = await Auth.ExecuteAuthRest<Records.FilesGetRequest, Records.FilesGetResponse>(
                "vault/files_download", rq);
            var fileResult = rs.Files.FirstOrDefault();
            if (fileResult == null)
            {
                throw new KeeperApiException("file_not_found", atta.Name ?? atta.Title);
            }

            if (fileResult.Status != Records.FileGetResult.FgSuccess)
            {
                var status = fileResult.Status.ToString().ToSnakeCase();
                if (status.StartsWith("fg_"))
                {
                    status = status.Substring(3);
                }

                throw new KeeperApiException(status, atta.Name ?? atta.Title);
            }

            using var ms = new MemoryStream();
            await DownloadFromUrl(new Uri(fileResult.Url), ms, Auth.Endpoint.WebProxy);
            if (!CryptoUtils.TryDecryptSymmetric(ms.ToArray(), atta.AttachmentKey, out var plainData))
            {
                throw new KeeperApiException("decrypt_failed", atta.Name ?? atta.Title);
            }

            await destination.WriteAsync(plainData, 0, plainData.Length);
        }
    }
}
