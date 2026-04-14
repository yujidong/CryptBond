#!/usr/bin/env python3
"""
Guardian FUSE 文件系统启动脚本
"""
import os
import sys
import logging
from guardian_fs import GuardianFS
from fuse import FUSE

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

def main():
    """启动 Guardian FUSE 文件系统"""
    # 检查必需的环境变量
    real_root = os.getenv('GUARDIAN_REAL_ROOT')
    guardian_socket = os.getenv('GUARDIAN_KEYAGENT_URL', 'http://localhost:8000')
    master_key = os.getenv('GUARDIAN_MASTER_KEY')


    if not all([real_root, guardian_socket, master_key]):
        logger.error("Missing required environment variables")
        sys.exit(1)

    # 检查实际根目录是否存在
    if not os.path.exists(real_root):
        logger.error(f"Real root directory does not exist: {real_root}")
        sys.exit(1)

    # 创建挂载点
    mount_point = os.path.join(real_root, 'guarded')
    logger.info(f"Created mount point: {mount_point}")

    # 启动 FUSE 文件系统
    try:
        fuse = FUSE(
            GuardianFS(
                real_root=real_root,
                guardian_socket=guardian_socket
            ),
            mount_point,
            foreground=True,  # 前台运行
            allow_other=True  # 允许其他用户访问
        )
        logger.info("Guardian FUSE filesystem started successfully")
        logger.info(f"Mounted at: {mount_point}")
        logger.info(f"Guardian KeyAgent URL: {guardian_socket}")

        # 保持运行
        fuse.join()
    except Exception as e:
        logger.error(f"Failed to start FUSE: {e}")
        sys.exit(1)


    logger.info("Guardian stopped")


if __name__ == '__main__':
    main()
