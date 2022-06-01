// SPDX-License-Identifier: GPL-2.0

#include <linux/iversion.h>
#include "ctree.h"
#include "accessors.h"
#include "btrfs_inode.h"
#include "disk-io.h"
#include "fs.h"
#include "fscrypt.h"
#include "ioctl.h"
#include "messages.h"
#include "transaction.h"
#include "xattr.h"

static int find_context(struct btrfs_inode *inode, struct btrfs_path *path, size_t len,
			struct btrfs_trans_handle *trans)
{
	struct btrfs_key key = {
		.objectid = btrfs_ino(inode),
		.type = BTRFS_FSCRYPT_INODE_CTX_KEY,
		.offset = 0,
	};
	int ret;

	ret = btrfs_search_slot(trans, inode->root, &key, path, 0, trans? 1: 0);
	if (ret == 1) {
		if (!trans)
			return -ENODATA;
		btrfs_release_path(path);
		ret = btrfs_insert_empty_item(trans, inode->root, path, &key, len);
	}
	if (ret < 0)
		return ret;

	ret = btrfs_item_size(path->nodes[0], path->slots[0]);
	if (ret > len)
		return -ERANGE;

	return ret;
}

static int btrfs_fscrypt_get_context(struct inode *inode, void *ctx, size_t len)
{
	struct btrfs_path *path;
	struct extent_buffer *leaf;
	unsigned long ptr;

	path = btrfs_alloc_path();
	if (!path)
		return -ENOMEM;

	len = find_context(BTRFS_I(inode), path, len, NULL);
	if (len < 0)
		goto out;

	leaf = path->nodes[0];
	ptr = btrfs_item_ptr_offset(leaf, path->slots[0]);
	read_extent_buffer(leaf, ctx, ptr, len);
out:
	btrfs_free_path(path);
	return len;
}

static int btrfs_fscrypt_set_context(struct inode *inode, const void *ctx,
				     size_t len, void *fs_data)
{
	struct btrfs_trans_handle *trans = fs_data;
	struct btrfs_path *path;
	struct extent_buffer *leaf;
	unsigned long ptr;
	int ret = 0;

	if (!trans)
		trans = btrfs_start_transaction(BTRFS_I(inode)->root, 2);
	if (IS_ERR(trans))
		return PTR_ERR(trans);

	path = btrfs_alloc_path();
	if (!path) {
		ret = -ENOMEM;
		goto out;
	}

	len = find_context(BTRFS_I(inode), path, len, trans);
	if (len < 0) {
		ret = len;
		goto out;
	}

	leaf = path->nodes[0];
	ptr = btrfs_item_ptr_offset(leaf, path->slots[0]);
	write_extent_buffer(leaf, ctx, ptr, len);
	btrfs_mark_buffer_dirty(trans, leaf);
	btrfs_release_path(path);

	if (!fs_data) {
		BTRFS_I(inode)->flags |= BTRFS_INODE_ENCRYPT;
		btrfs_sync_inode_flags_to_i_flags(BTRFS_I(inode));
		inode_inc_iversion(inode);
		inode_set_ctime_current(inode);
		ret = btrfs_update_inode(trans, BTRFS_I(inode));
		if (ret)
			btrfs_abort_transaction(trans, ret);
out:
		btrfs_end_transaction(trans);
	}
	btrfs_free_path(path);
	return ret;
}

static bool btrfs_fscrypt_empty_dir(struct inode *inode)
{
	return inode->i_size == BTRFS_EMPTY_DIR_SIZE;
}

const struct fscrypt_operations btrfs_fscrypt_ops = {
	.inode_info_offs	= (int)offsetof(struct btrfs_inode, i_crypt_info) -
				  (int)offsetof(struct btrfs_inode, vfs_inode),
	.get_context		= btrfs_fscrypt_get_context,
	.set_context		= btrfs_fscrypt_set_context,
	.empty_dir		= btrfs_fscrypt_empty_dir,
};
