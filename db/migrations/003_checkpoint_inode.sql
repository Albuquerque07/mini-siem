-- O tamanho só revela um arquivo trocado se o novo ainda for menor que a posição salva.
-- O inode muda quando o log é rotacionado ou recriado, qualquer que seja o tamanho.
ALTER TABLE checkpoints DROP COLUMN file_size;
ALTER TABLE checkpoints ADD COLUMN file_inode bigint CHECK (file_inode >= 0);
