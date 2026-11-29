#ifndef _LINUX_MEMFD_H
#define _LINUX_MEMFD_H

#include <linux/types.h>

/* flags for memfd_create(2) (see sys_memfd_create()) */
#define MFD_CLOEXEC		0x0001U
#define MFD_ALLOW_SEALING	0x0002U

#define MFD_NAME_MAX_LEN	249

#endif /* _LINUX_MEMFD_H */
