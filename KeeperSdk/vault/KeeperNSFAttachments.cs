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
        /// <summary>Largest file, in bytes that can be attached to a Keeper NSF record (5 MB).</summary>
        public const long MaxNsfAttachmentSize = 5L * 1024 * 1024;

        /// <summary>
        /// Returns the files attached to a Keeper NSF record.
        /// </summary>
        /// <param name="record">Keeper NSF record.</param>
        /// <returns>Attachments the current user can decrypt. Linked records that are not files are skipped.</returns>
        public IEnumerable<IAttachment> RecordAttachments(KeeperNSFRecord record)
        {
            if (record == null) yield break;

            // Stored links update during sync-down, but the fileRef field holds the current attachments.
            // Only files listed there are attachments, so a removed file stays hidden before the next sync,
            // and a record without a fileRef field has none (old links are ignored).
            var referenced = new HashSet<string>(
                (record.Data?.Fields ?? Enumerable.Empty<NsfRecordFieldData>())
                .Where(f => string.Equals(f?.Type, "fileRef", StringComparison.OrdinalIgnoreCase))
                .SelectMany(f => f.Value ?? Array.Empty<object>())
                .Select(v => v as string)
                .Where(v => !string.IsNullOrEmpty(v)),
                StringComparer.Ordinal);
            if (referenced.Count == 0) yield break;

            var links = Storage.KdRecordLinks.GetLinksForSubject(record.RecordUid);
            foreach (var link in links)
            {
                if (string.IsNullOrEmpty(link.ChildRecordUid)) continue;
                if (!referenced.Contains(link.ChildRecordUid)) continue;

                // Files uploaded through vault/files_add may sync back as classic file records.
                if (!TryGetKeeperNSFRecord(link.ChildRecordUid, out var child))
                {
                    if (TryGetKeeperRecord(link.ChildRecordUid, out var classic) &&
                        classic is FileRecord file && file.RecordKey != null)
                    {
                        yield return new KeeperNSFAttachment
                        {
                            Id = file.Uid,
                            Name = file.Name ?? file.Title,
                            Title = file.Title ?? file.Name,
                            MimeType = file.MimeType,
                            Size = file.FileSize,
                            LastModified = file.LastModified,
                            AttachmentKey = file.RecordKey,
                        };
                    }

                    continue;
                }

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

            var all = RecordAttachments(record).ToArray();
            IAttachment atta;
            if (string.IsNullOrEmpty(attachment))
            {
                atta = all.FirstOrDefault();
            }
            else
            {
                // An ID is unique and wins. A name or title that several files share is ambiguous: fail instead of guessing.
                atta = all.FirstOrDefault(x => string.Equals(x.Id, attachment, StringComparison.Ordinal));
                if (atta == null)
                {
                    var byName = all.Where(x => string.Equals(x.Name, attachment, StringComparison.OrdinalIgnoreCase)
                                                || string.Equals(x.Title, attachment, StringComparison.OrdinalIgnoreCase)).ToArray();
                    if (byName.Length > 1)
                    {
                        throw new KeeperInvalidParameter("Vault::DownloadAttachment", "attachment", attachment,
                            "matches several attachments; use the attachment ID");
                    }

                    atta = byName.FirstOrDefault();
                }
            }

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

        /// <summary>
        /// Encrypts and uploads a file, and attaches it to a Keeper NSF record.
        /// </summary>
        /// <param name="record">Keeper NSF record. The user needs edit access to it.</param>
        /// <param name="uploadTask">Upload task.</param>
        /// <remarks>
        /// The file is uploaded first, then the record is updated with the new <c>fileRef</c> and a link
        /// that carries the file key encrypted with the record key. If the record update fails, the uploaded
        /// file stays on the server unlinked.
        /// </remarks>
        public async Task UploadAttachment(KeeperNSFRecord record, IAttachmentUploadTask uploadTask)
        {
            if (record == null) throw new ArgumentNullException(nameof(record));
            if (uploadTask == null) throw new ArgumentNullException(nameof(uploadTask));
            if (uploadTask.Stream == null)
            {
                throw new KeeperInvalidParameter("Vault::UploadAttachment", "uploadTask", "GetStream()", "null");
            }

            // The file is loaded into memory during encryption, so we check its size before reading or uploading.
            // If the stream size is unknown, we reject it.
            var stream = uploadTask.Stream;
            if (!stream.CanSeek)
            {
                throw new KeeperInvalidParameter("Vault::UploadAttachment", "uploadTask", "Stream",
                    "must be seekable so its size can be checked");
            }

            var size = stream.Length - stream.Position;
            if (size > MaxNsfAttachmentSize)
            {
                throw new VaultException(
                    $"Attachment \"{uploadTask.Name}\" is {size:N0} bytes; the maximum is {MaxNsfAttachmentSize:N0} bytes (5 MB).");
            }

            // Check the record before uploading anything, so a record that cannot be edited does not leave an orphan file.
            if (!VaultExtensions.TryConvertKeeperNSFRecordToTypedRecord(record, out var typed) || typed == null)
            {
                throw new VaultException($"Keeper NSF record '{record.RecordUid}' cannot be edited: record key or data is not available");
            }

            var (fileUid, fileKey) = await UploadTypedFileAsync(uploadTask).ConfigureAwait(false);
            typed.LinkedKeys ??= new Dictionary<string, byte[]>();
            typed.LinkedKeys[fileUid] = fileKey;
            AddFileRef(typed, fileUid);

            await UpdateRecord(typed, false).ConfigureAwait(false);

            // Stored record links refresh on sync-down; the new file shows in RecordAttachments after it.
            await ScheduleSyncDown(TimeSpan.FromMilliseconds(100)).ConfigureAwait(false);
        }

        /// <summary>
        /// Removes a file attachment from a Keeper NSF record by dropping its <c>fileRef</c> reference and
        /// updating the record, like <see cref="DeleteAttachment(KeeperRecord, string)"/> does for classic records.
        /// </summary>
        /// <param name="record">Keeper NSF record.</param>
        /// <param name="attachmentId">Attachment ID (the file record UID).</param>
        /// <returns><c>true</c> if the attachment was removed; <c>false</c> if the record does not reference it.</returns>
        public async Task<bool> DeleteAttachment(KeeperNSFRecord record, string attachmentId)
        {
            if (record == null) throw new ArgumentNullException(nameof(record));
            if (string.IsNullOrEmpty(attachmentId)) return false;

            if (!VaultExtensions.TryConvertKeeperNSFRecordToTypedRecord(record, out var typed) || typed == null)
            {
                throw new VaultException($"Keeper NSF record '{record.RecordUid}' cannot be edited: record key or data is not available");
            }

            var fileRef = typed.Fields
                .Where(x => string.Equals(x.FieldName, "fileRef", StringComparison.OrdinalIgnoreCase))
                .OfType<TypedField<string>>().FirstOrDefault();
            if (fileRef == null || !fileRef.Values.Remove(attachmentId))
            {
                return false;
            }

            await UpdateRecord(typed, false).ConfigureAwait(false);
            return true;
        }
    }
}
