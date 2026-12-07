/*
 * Unix network enumeration helpers.
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 */

#ifndef __WINE_UNIX_NET_H
#define __WINE_UNIX_NET_H

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <unistd.h>
#ifdef HAVE_IFADDRS_H
#include <ifaddrs.h>
#endif
#ifdef HAVE_NET_IF_H
#include <net/if.h>
#endif
#ifdef HAVE_NETINET_IN_H
#include <netinet/in.h>
#endif

#if defined(__linux__) && defined(HAVE_LINUX_RTNETLINK_H)
#include <linux/rtnetlink.h>
#include <sys/time.h>

/* Android may deny an explicit NETLINK_ROUTE bind and RTM_GETLINK while still
 * permitting unicast address and route dumps.  Do not bind or join groups here.
 * Each request owns its socket, so concurrent callers cannot consume replies
 * belonging to another dump. */
static inline int wine_netlink_dump( unsigned short type, unsigned char family, void **buffer, size_t *size )
{
    struct
    {
        struct nlmsghdr hdr;
        struct rtgenmsg msg;
    } request = {0};
    struct sockaddr_nl kernel = {0};
    struct timeval timeout = {2, 0};
    char *data = NULL, *tmp;
    size_t used = 0, capacity = 0;
    int fd, saved_errno;

    *buffer = NULL;
    *size = 0;
    if ((fd = socket( AF_NETLINK, SOCK_RAW, NETLINK_ROUTE )) == -1) return -1;
    if (setsockopt( fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout) )) goto failed;
    kernel.nl_family = AF_NETLINK;
    request.hdr.nlmsg_len = NLMSG_LENGTH( sizeof(request.msg) );
    request.hdr.nlmsg_type = type;
    request.hdr.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
    request.hdr.nlmsg_seq = 1;
    request.msg.rtgen_family = family;
    if (sendto( fd, &request, request.hdr.nlmsg_len, 0, (struct sockaddr *)&kernel, sizeof(kernel) ) == -1)
        goto failed;

    for (;;)
    {
        union { struct nlmsghdr align; char data[32768]; } packet;
        struct sockaddr_nl sender = {0};
        struct iovec iov = {packet.data, sizeof(packet.data)};
        struct msghdr msg = {0};
        struct nlmsghdr *hdr;
        ssize_t received;
        int remaining;

        msg.msg_name = &sender;
        msg.msg_namelen = sizeof(sender);
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1;
        do received = recvmsg( fd, &msg, 0 ); while (received == -1 && errno == EINTR);
        if (received == -1) goto failed;
        if (!received || msg.msg_flags & MSG_TRUNC) { errno = EIO; goto failed; }
        if (msg.msg_namelen < sizeof(sender) || sender.nl_family != AF_NETLINK || sender.nl_pid)
        {
            errno = EIO;
            goto failed;
        }
        remaining = received;
        for (hdr = (struct nlmsghdr *)packet.data; NLMSG_OK( hdr, remaining ); hdr = NLMSG_NEXT( hdr, remaining ))
        {
            size_t len = NLMSG_ALIGN( hdr->nlmsg_len );

            if (hdr->nlmsg_seq != request.hdr.nlmsg_seq) continue;
            if (hdr->nlmsg_flags & NLM_F_DUMP_INTR) { errno = EAGAIN; goto failed; }
            if (hdr->nlmsg_type == NLMSG_DONE)
            {
                if (NLMSG_PAYLOAD( hdr, 0 ) >= sizeof(int))
                {
                    int error;
                    memcpy( &error, NLMSG_DATA(hdr), sizeof(error) );
                    if (error) { errno = error < 0 ? -error : EIO; goto failed; }
                }
                close( fd );
                *buffer = data;
                *size = used;
                return 0;
            }
            if (hdr->nlmsg_type == NLMSG_ERROR)
            {
                struct nlmsgerr *error = NLMSG_DATA(hdr);
                if (NLMSG_PAYLOAD( hdr, 0 ) < sizeof(*error)) { errno = EIO; goto failed; }
                if (error->error) { errno = error->error < 0 ? -error->error : EIO; goto failed; }
                continue;
            }
            if (hdr->nlmsg_type == NLMSG_OVERRUN) { errno = ENOBUFS; goto failed; }
            /* Bound allocation as well as the receive wait for malformed dumps. */
            if (used + len > 16 * 1024 * 1024) { errno = EOVERFLOW; goto failed; }
            if (used + len > capacity)
            {
                capacity = (used + len) * 2;
                if (!(tmp = realloc( data, capacity ))) { errno = ENOMEM; goto failed; }
                data = tmp;
            }
            memcpy( data + used, hdr, hdr->nlmsg_len );
            memset( data + used + hdr->nlmsg_len, 0, len - hdr->nlmsg_len );
            used += len;
        }
        if (remaining) { errno = EIO; goto failed; }
    }

failed:
    saved_errno = errno;
    close( fd );
    free( data );
    errno = saved_errno;
    return -1;
}
#endif /* __linux__ && HAVE_LINUX_RTNETLINK_H */

#ifdef HAVE_GETIFADDRS
struct wine_ifaddrs
{
    struct ifaddrs *list;
    int allocated;
};

#ifdef __linux__
struct wine_ifaddr
{
    struct ifaddrs addr;
    struct sockaddr_storage address, netmask, broadcast;
    char name[IFNAMSIZ];
};

static inline void wine_freeifaddrs_fallback( struct ifaddrs *list )
{
    while (list)
    {
        struct ifaddrs *next = list->ifa_next;
        free( list );
        list = next;
    }
}

static inline struct wine_ifaddr *wine_alloc_ifaddr( int fd, const char *name )
{
    struct wine_ifaddr *entry;
    struct ifreq req = {0};

    if (!(entry = calloc( 1, sizeof(*entry) ))) return NULL;
    memcpy( entry->name, name, strnlen( name, sizeof(entry->name) - 1 ) );
    entry->addr.ifa_name = entry->name;
    entry->addr.ifa_addr = (struct sockaddr *)&entry->address;
    entry->addr.ifa_netmask = (struct sockaddr *)&entry->netmask;
    memcpy( req.ifr_name, entry->name, sizeof(req.ifr_name) );
    if (ioctl( fd, SIOCGIFFLAGS, &req ))
    {
        int saved_errno = errno;
        free( entry );
        errno = saved_errno;
        return NULL;
    }
    entry->addr.ifa_flags = (unsigned short)req.ifr_flags;
    return entry;
}

#ifdef HAVE_LINUX_RTNETLINK_H
static inline int wine_getifaddrs_netlink( int fd, struct ifaddrs **list )
{
    struct nlmsghdr *hdr;
    void *buffer;
    size_t size;
    int remaining, name_errno = 0, saved_errno;

    if (wine_netlink_dump( RTM_GETADDR, AF_UNSPEC, &buffer, &size )) return -1;
    remaining = size;
    for (hdr = buffer; NLMSG_OK( hdr, remaining ); hdr = NLMSG_NEXT( hdr, remaining ))
    {
        struct ifaddrmsg *msg = NLMSG_DATA(hdr);
        const void *address = NULL, *local = NULL, *broadcast = NULL;
        struct wine_ifaddr *entry;
        struct rtattr *attr;
        char name[IFNAMSIZ];
        unsigned int addr_size, max_prefix, i;
        unsigned char *mask;
        int len;

        if (hdr->nlmsg_type != RTM_NEWADDR) continue;
        if (NLMSG_PAYLOAD( hdr, 0 ) < sizeof(*msg)) { errno = EIO; goto failed; }
        if (msg->ifa_family != AF_INET && msg->ifa_family != AF_INET6) continue;
        addr_size = msg->ifa_family == AF_INET ? 4 : 16;
        max_prefix = addr_size * 8;
        if (msg->ifa_prefixlen > max_prefix) { errno = EIO; goto failed; }
        len = IFA_PAYLOAD(hdr);
        for (attr = IFA_RTA(msg); RTA_OK( attr, len ); attr = RTA_NEXT( attr, len ))
        {
            switch (attr->rta_type)
            {
            case IFA_ADDRESS:
            case IFA_LOCAL:
            case IFA_BROADCAST:
                if (RTA_PAYLOAD(attr) != addr_size) { errno = EIO; goto failed; }
                if (attr->rta_type == IFA_ADDRESS) address = RTA_DATA(attr);
                else if (attr->rta_type == IFA_LOCAL) local = RTA_DATA(attr);
                else broadcast = RTA_DATA(attr);
                break;
            }
        }
        if (len) { errno = EIO; goto failed; }
        if (!local) local = address;
        if (!local) continue;
        if (!if_indextoname( msg->ifa_index, name ))
        {
            name_errno = errno ? errno : ENODEV;
            continue;
        }
        if (!(entry = wine_alloc_ifaddr( fd, name ))) goto failed;
        if (msg->ifa_family == AF_INET)
        {
            struct sockaddr_in *addr = (struct sockaddr_in *)&entry->address;
            struct sockaddr_in *netmask = (struct sockaddr_in *)&entry->netmask;
            struct sockaddr_in *broadaddr = (struct sockaddr_in *)&entry->broadcast;

            addr->sin_family = netmask->sin_family = broadaddr->sin_family = AF_INET;
            memcpy( &addr->sin_addr, local, addr_size );
            mask = (unsigned char *)&netmask->sin_addr;
            if (entry->addr.ifa_flags & IFF_POINTOPOINT && address)
            {
                memcpy( &broadaddr->sin_addr, address, addr_size );
                entry->addr.ifa_dstaddr = (struct sockaddr *)broadaddr;
            }
            else if (broadcast)
            {
                memcpy( &broadaddr->sin_addr, broadcast, addr_size );
                entry->addr.ifa_broadaddr = (struct sockaddr *)broadaddr;
            }
        }
        else
        {
            struct sockaddr_in6 *addr = (struct sockaddr_in6 *)&entry->address;
            struct sockaddr_in6 *netmask = (struct sockaddr_in6 *)&entry->netmask;

            addr->sin6_family = netmask->sin6_family = AF_INET6;
            memcpy( &addr->sin6_addr, local, addr_size );
            if (IN6_IS_ADDR_LINKLOCAL( &addr->sin6_addr ) || IN6_IS_ADDR_MC_LINKLOCAL( &addr->sin6_addr ))
                addr->sin6_scope_id = msg->ifa_index;
            mask = (unsigned char *)&netmask->sin6_addr;
        }
        for (i = 0; i < msg->ifa_prefixlen; ++i) mask[i / 8] |= 0x80 >> (i % 8);
        entry->addr.ifa_next = *list;
        *list = &entry->addr;
    }
    if (remaining) { errno = EIO; goto failed; }
    /* A dump whose names were all denied is not an empty interface table. */
    if (!*list && name_errno) { errno = name_errno; goto failed; }
    free( buffer );
    return 0;

failed:
    saved_errno = errno;
    free( buffer );
    wine_freeifaddrs_fallback( *list );
    *list = NULL;
    errno = saved_errno;
    return -1;
}

#endif /* HAVE_LINUX_RTNETLINK_H */

/* Last resort on kernels which also restrict RTM_GETADDR.  SIOCGIFCONF only
 * provides IPv4; do not fabricate IPv6 addresses or physical addresses. */
static inline int wine_getifaddrs_ioctl( int fd, struct ifaddrs **list )
{
    struct ifconf conf;
    struct ifreq *req;
    char *buffer = NULL, *tmp;
    int size = 16 * sizeof(*req), i, saved_errno;

    for (;;)
    {
        if (!(tmp = realloc( buffer, size ))) { errno = ENOMEM; goto failed; }
        buffer = tmp;
        conf.ifc_len = size;
        conf.ifc_buf = buffer;
        if (ioctl( fd, SIOCGIFCONF, &conf )) goto failed;
        if (conf.ifc_len < size - sizeof(*req)) break;
        if (size >= 1024 * 1024) { errno = EOVERFLOW; goto failed; }
        size *= 2;
    }
    for (i = 0; i + sizeof(*req) <= conf.ifc_len; i += sizeof(*req))
    {
        struct wine_ifaddr *entry;
        struct ifreq mask;

        req = (struct ifreq *)(buffer + i);
        if (req->ifr_addr.sa_family != AF_INET) continue;
        req->ifr_name[IFNAMSIZ - 1] = 0;
        if (!(entry = wine_alloc_ifaddr( fd, req->ifr_name ))) goto failed;
        memcpy( &entry->address, &req->ifr_addr, sizeof(struct sockaddr_in) );
        mask = *req;
        if (ioctl( fd, SIOCGIFNETMASK, &mask ))
        {
            saved_errno = errno;
            free( entry );
            errno = saved_errno;
            goto failed;
        }
        memcpy( &entry->netmask, &mask.ifr_netmask, sizeof(struct sockaddr_in) );
        entry->addr.ifa_next = *list;
        *list = &entry->addr;
    }
    free( buffer );
    return 0;

failed:
    saved_errno = errno;
    free( buffer );
    wine_freeifaddrs_fallback( *list );
    *list = NULL;
    errno = saved_errno;
    return -1;
}
#endif /* __linux__ */

static inline int wine_getifaddrs( struct wine_ifaddrs *snapshot )
{
    snapshot->list = NULL;
    snapshot->allocated = 0;
    if (!getifaddrs( &snapshot->list )) return 0;
#ifdef __linux__
    if (errno == EACCES || errno == EPERM)
    {
        int fd, ret, saved_errno;

        snapshot->list = NULL;
        snapshot->allocated = 1;
        if ((fd = socket( AF_INET, SOCK_DGRAM, 0 )) == -1) return -1;
#ifdef HAVE_LINUX_RTNETLINK_H
        ret = wine_getifaddrs_netlink( fd, &snapshot->list );
        if (ret && errno != ENOMEM)
#endif
            ret = wine_getifaddrs_ioctl( fd, &snapshot->list );
        saved_errno = errno;
        close( fd );
        errno = saved_errno;
        return ret;
    }
#endif
    return -1;
}

static inline void wine_freeifaddrs( struct wine_ifaddrs *snapshot )
{
#ifdef __linux__
    if (snapshot->allocated) wine_freeifaddrs_fallback( snapshot->list );
    else
#endif
        freeifaddrs( snapshot->list );
    snapshot->list = NULL;
}
#endif /* HAVE_GETIFADDRS */

#endif /* __WINE_UNIX_NET_H */
