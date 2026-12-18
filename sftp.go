package main

import (
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	gliderssh "github.com/gliderlabs/ssh"
	"github.com/pkg/sftp"
)

func (a *App) handleSFTP(s gliderssh.Session) {
	epoch, ok := a.limiter.acquire("sftp")
	if !ok {
		fmt.Fprintln(s.Stderr(), "已有 1 个文件传输会话，第二个被拒绝")
		a.logger.Event("拒绝第二个文件传输会话 (来自 %s)", s.RemoteAddr())
		return
	}
	defer func() {
		a.limiter.release("sftp", epoch)
		a.lastActiv.Store(time.Now().Unix())
	}()
	a.lastActiv.Store(time.Now().Unix())
	a.logger.Event("文件传输会话已连接 (来自 %s)", s.RemoteAddr())
	// 审计只记录命令与结果；纯文件传输不产生审计文件，也不写流水。
	h := &fsHandler{root: a.cfg.Root, app: a}
	rs := sftp.NewRequestServer(s, sftp.Handlers{
		FileGet:  h,
		FilePut:  h,
		FileCmd:  h,
		FileList: h,
	})
	// 不调用 rs.Close()：它会关闭底层 SSH channel，使库随后发送的
	// exit-status 失败，OpenSSH scp 会把已成功的传输判为 Exit status -1。
	// channel 的关闭交给 gliderlabs/ssh 在 handler 返回后的 sess.Exit(0) 完成。
	if err := rs.Serve(); err != nil && err != io.EOF {
		a.logger.Event("SFTP 会话结束：%v", err)
	}
	a.logger.Event("文件传输会话结束")
}

// fsHandler 把 SFTP 的 POSIX 路径映射到本地根目录（默认 exe 所在目录）。
type fsHandler struct {
	root string
	app  *App
}

func (h *fsHandler) local(p string) (string, error) {
	clean := path.Clean("/" + strings.ReplaceAll(p, "\\", "/"))
	rel := strings.TrimPrefix(clean, "/")
	target := filepath.Join(h.root, filepath.FromSlash(rel))
	abs, err := filepath.Abs(target)
	if err != nil {
		return "", sftp.ErrSSHFxFailure
	}
	r, err := filepath.Rel(h.root, abs)
	if err != nil || r == ".." || strings.HasPrefix(r, ".."+string(filepath.Separator)) || filepath.IsAbs(r) {
		return "", sftp.ErrSSHFxPermissionDenied
	}
	return abs, nil
}

func (h *fsHandler) OpenFile(r *sftp.Request) (sftp.WriterAtReaderAt, error) {
	p, err := h.local(r.Filepath)
	if err != nil {
		return nil, err
	}
	f := r.Pflags()
	flags := 0
	switch {
	case f.Read && f.Write:
		flags = os.O_RDWR
	case f.Write:
		flags = os.O_WRONLY
	default:
		flags = os.O_RDONLY
	}
	if f.Creat {
		flags |= os.O_CREATE
	}
	if f.Trunc {
		flags |= os.O_TRUNC
	}
	if f.Excl {
		flags |= os.O_EXCL
	}
	if f.Append {
		flags |= os.O_APPEND
	}
	file, err := os.OpenFile(p, flags, 0666)
	if err != nil {
		return nil, err
	}
	return file, nil
}

func (h *fsHandler) Fileread(r *sftp.Request) (io.ReaderAt, error) {
	return h.OpenFile(r)
}

func (h *fsHandler) Filewrite(r *sftp.Request) (io.WriterAt, error) {
	return h.OpenFile(r)
}

func (h *fsHandler) Filecmd(r *sftp.Request) error {
	switch r.Method {
	case "Setstat":
		p, err := h.local(r.Filepath)
		if err != nil {
			return err
		}
		af := r.AttrFlags()
		if af.Size {
			return os.Truncate(p, int64(r.Attributes().Size))
		}
		if af.Permissions {
			return os.Chmod(p, r.Attributes().FileMode().Perm())
		}
		return nil
	case "Rename", "PosixRename":
		src, err := h.local(r.Filepath)
		if err != nil {
			return err
		}
		dst, err := h.local(r.Target)
		if err != nil {
			return err
		}
		return os.Rename(src, dst)
	case "Remove", "Rmdir":
		p, err := h.local(r.Filepath)
		if err != nil {
			return err
		}
		return os.Remove(p)
	case "Mkdir":
		p, err := h.local(r.Filepath)
		if err != nil {
			return err
		}
		return os.Mkdir(p, 0777)
	default:
		return sftp.ErrSSHFxOpUnsupported
	}
}

func (h *fsHandler) Filelist(r *sftp.Request) (sftp.ListerAt, error) {
	p, err := h.local(r.Filepath)
	if err != nil {
		return nil, err
	}
	switch r.Method {
	case "List":
		f, err := os.Open(p)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		infos, err := f.Readdir(-1)
		if err != nil && len(infos) == 0 {
			return nil, err
		}
		return &lister{files: infos}, nil
	case "Stat", "Lstat":
		var fi os.FileInfo
		if r.Method == "Lstat" {
			fi, err = os.Lstat(p)
		} else {
			fi, err = os.Stat(p)
		}
		if err != nil {
			return nil, err
		}
		return &lister{files: []os.FileInfo{fi}}, nil
	default:
		return nil, sftp.ErrSSHFxOpUnsupported
	}
}

func (h *fsHandler) Lstat(r *sftp.Request) (sftp.ListerAt, error) {
	return h.Filelist(r)
}

func (h *fsHandler) RealPath(p string) (string, error) {
	return path.Clean("/" + strings.ReplaceAll(p, "\\", "/")), nil
}

type lister struct {
	files []os.FileInfo
}

func (l *lister) ListAt(out []os.FileInfo, offset int64) (int, error) {
	if offset >= int64(len(l.files)) {
		return 0, io.EOF
	}
	n := copy(out, l.files[offset:])
	if n < len(out) {
		return n, io.EOF
	}
	return n, nil
}
