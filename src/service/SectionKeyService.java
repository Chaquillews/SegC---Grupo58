package service;

import storage.SectionKeyRepository;

public class SectionKeyService {

    private final SectionKeyRepository repository;

    public SectionKeyService(SectionKeyRepository repository) {
        this.repository = repository;
    }

    public void storeEncryptedSectionKey(
            String houseName,
            String section,
            String userId,
            byte[] encryptedKey
    ) throws Exception {

        repository.saveEncryptedSectionKey(
                houseName,
                section,
                userId,
                encryptedKey
        );
    }

    public byte[] getEncryptedSectionKey(
            String houseName,
            String section,
            String userId
    ) throws Exception {

        return repository.loadEncryptedSectionKey(
                houseName,
                section,
                userId
        );
    }

    public boolean hasEncryptedSectionKey(
            String houseName,
            String section,
            String userId
    ) {
        return repository.exists(houseName, section, userId);
    }
}